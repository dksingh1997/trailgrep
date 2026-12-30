"""The search engine contract: what Trailgrep needs from an engine, whichever one it is.

Nothing here talks to an engine. This module holds

- how a deployment names its indexes in the engine (`engine_index_id`, the prefix),
- what an index can answer on its own (`IndexCaps`, the profiles),
- the one error every provider raises (`EngineError`),
- the `Engine` protocol: the methods the rest of Trailgrep calls, each with what a
  provider must guarantee,
- small helpers a provider is free to use (`with_time_range`, `batches`, `field_kinds`).

A provider is one module in this package (`quickwit.py`, `chunk/`) or a class of
your own, chosen by configuration (`registry.py`). The in-memory engine of the tests
(`fake.py`) follows the same contract.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import time
from typing import Any, Dict, Iterable, Iterator, List, NamedTuple, Optional, Tuple

try:  # typing.Protocol exists from Python 3.8
    from typing import Protocol
except ImportError:  # pragma: no cover
    Protocol = object  # type: ignore

# ------------------------------------------------------------------ index names

DEFAULT_INDEX_PREFIX = "trailgrep-"
PREFIX_VARIABLE = "TRAILGREP_ENGINE_INDEX_PREFIX"
_PREFIX_FORM = re.compile(r"^[a-z][a-z0-9-]{0,30}-$")


def index_prefix_from(environ: Any) -> str:
    """The prefix this deployment puts before its index names in the engine.

    Every index of a deployment is `<prefix><name>` in the engine, and a deployment only
    ever lists, searches and deletes ids that start with its prefix. Two deployments with
    different prefixes can therefore share one engine without seeing each other's data,
    including the built-in indexes. It is read from the environment and from nowhere
    else, because the server, its ingest worker processes and the command line must all
    agree on it. Changing it on a deployment that holds data hides that data until it is
    changed back.
    """
    value = (environ.get(PREFIX_VARIABLE) or "").strip()
    if not value:
        return DEFAULT_INDEX_PREFIX
    if not _PREFIX_FORM.match(value):
        raise ValueError(
            "%s is %r. It must be 2 to 32 characters, start with a lowercase letter, hold "
            "only lowercase letters, digits and hyphens, and end with a hyphen, for "
            "example acme-prod-." % (PREFIX_VARIABLE, value))
    return value


INDEX_PREFIX = index_prefix_from(os.environ)
INDEX_NAME = re.compile(r"^[a-z][a-z0-9-]{0,62}$")
#: Largest payload of one ingest request, and what `batches` cuts events into.
MAX_BATCH_BYTES = 8 * 1024 * 1024
#: Most hits one search may ask for (`size`). Callers page with `search_after` beyond it.
MAX_PAGE = 10000
#: How long a provider may remember the answer of `index_caps` for one index.
CAPS_CACHE_SECONDS = 60.0


class EngineError(RuntimeError):
    """The engine refused a request or could not be reached.

    `status` is the HTTP-style status of the refusal: 404 for an index that does not
    exist, 400 for a request the engine cannot read, 429 or 503 for back-pressure. It is
    None when the engine could not be reached at all, and callers tell "is it down" from
    "did it refuse" by exactly that. `body` is what the engine answered, when it did.

    When `ingest` raises after the engine took a part of the call, the error can say
    how much: `accepted` is the number of events, counted from the first event given
    to that call, whose fate is settled (they are stored, or were rejected for good),
    and `rejected` is how many of those were rejected for good. Both are None when the
    engine does not know; the caller then has to take it that none of the call's
    events is settled. A provider sets them on the error before it raises it
    (`error = EngineError(...); error.accepted = n`). A caller that sends the events
    again starts after the first `accepted` ones (`ingest.runner`).

    `unknown` is True on the error of an `ingest` whose outcome the engine could not
    find out: the events after the first `accepted` ones were sent to the store, and
    whether they are part of the index was not answered. They may be. A caller that
    sends them again stores them a second time when they are; one that does not loses
    them when they are not. It is False on every other error: there the events that
    are not settled are not stored.

    An engine that can find out later says how on such an error: `pending` holds
    plain values (a dict) that its `resolve(name, pending)` takes. `resolve` answers
    True when the events in question are part of the index after all, False when they
    are not and will not be, None when it still cannot tell. When it says True, the
    first `pending["accepted"]` events of the call are settled, `pending["rejected"]`
    of them rejected for good. A caller asks before it sends anything again
    (`ingest.runner`); an engine without `resolve`, or an error without `pending`,
    leaves the caller with `unknown` alone.
    """

    #: See the class: how much of an `ingest` call was settled before it failed.
    accepted = None  # type: Optional[int]
    rejected = None  # type: Optional[int]
    #: See the class: the events that are not settled may be stored all the same.
    unknown = False
    #: See the class: what `resolve` needs to find out what became of them.
    pending = None  # type: Optional[Dict[str, Any]]

    def __init__(self, message: str, status: Optional[int] = None, body: Any = None):
        RuntimeError.__init__(self, message)
        self.status = status
        self.body = body
        self.accepted = None
        self.rejected = None
        self.unknown = False
        self.pending = None


def exact_total(found: Any) -> int:
    """Reject missing or incomplete counts before making a data or detection decision."""
    hits = found.get("hits") if isinstance(found, dict) else None
    total = hits.get("total") if isinstance(hits, dict) else None
    relation = "eq"
    if isinstance(total, dict):
        total, relation = total.get("value"), total.get("relation", "eq")
    if (isinstance(total, bool) or not isinstance(total, int) or total < 0
            or relation != "eq"):
        raise EngineError("the engine did not say exactly how many events match", status=503)
    shards = found.get("_shards")
    if (found.get("timed_out") or found.get("partial") or found.get("unacknowledged")
            or found.get("approximate") or (isinstance(shards, dict) and shards.get("failed"))):
        raise EngineError("the engine counted the matching events in a part of the index only",
                          status=503)
    return total


def engine_index_id(name: str) -> str:
    """The id the index `name` has in the engine: the deployment's prefix, then the name.
    Raises EngineError for a name that is not lowercase letters, digits and hyphens."""
    if not INDEX_NAME.match(name):
        raise EngineError("invalid index name %r: use lowercase letters, digits and hyphens"
                          % (name,))
    return INDEX_PREFIX + name


# ------------------------------------------------------------------ index capabilities

class IndexCaps(NamedTuple):
    """What an index can answer without a row check. See docs/spec/event-model.md, section 7.

    `field_tokens`: every field has its own token index, so `f:v` runs in the engine.
    `all_positions`: `_all` keeps token positions, so a phrase runs in the engine.
    `long_paths`: the index has the `_long` field, which names the fields of each event
    that hold a string of 255 bytes or more. The engine keeps no value column for such a
    string, so `exists`, comparisons and group-by need `_long` to stay complete. Indexes
    made before `_long` existed have False here.
    `columns`: the roots whose fields have a value column (`("ecs",)`: `ecs` and every
    field below it), or None when every field has one. Exact match, comparisons, `exists`
    and aggregations use value columns. A field without one is found through `_all` and
    checked row by row, and the engine cannot group or aggregate by it. The reserved
    fields `_time`, `_ingest_time` and `_type` have their column on every profile.
    """
    profile: str
    field_tokens: bool
    all_positions: bool
    long_paths: bool = True
    columns: Optional[Tuple[str, ...]] = None


#: The roots that keep their value columns on the `slim` profile: the normalized fields.
SLIM_COLUMNS = ("ecs",)

#: Index profiles, largest and most capable first.
PROFILES: Dict[str, IndexCaps] = {
    "full": IndexCaps("full", True, True),
    "lean": IndexCaps("lean", False, True),
    "compact": IndexCaps("compact", False, False),
    "slim": IndexCaps("slim", False, False, True, SLIM_COLUMNS),
}
DEFAULT_PROFILE = "full"


def caps_for(profile: Optional[str]) -> IndexCaps:
    """The capabilities of a profile by name; None is the default profile. Raises
    EngineError for a name that is no profile."""
    try:
        return PROFILES[profile or DEFAULT_PROFILE]
    except KeyError:
        raise EngineError("unknown index profile %r: use %s" % (profile, ", ".join(PROFILES)))


def has_column(caps: Any, name: str) -> bool:
    """Does the field `name` have a value column on an index with these capabilities?
    Asked of the fields of an event; the reserved fields are not looked at here."""
    roots = getattr(caps, "columns", None)
    if roots is None:
        return True
    return any(name == root or name.startswith(root + ".") for root in roots)


def caps_from(field_tokens: bool, all_positions: bool, long_paths: bool,
              columns: Optional[Iterable[str]] = None) -> IndexCaps:
    """The capabilities a provider read back from one of its indexes, as the profile
    that has them, or as the profile `custom` when none does."""
    roots = None if columns is None else tuple(sorted(set(columns)))
    for caps in PROFILES.values():
        if caps.field_tokens == field_tokens and caps.all_positions == all_positions \
                and caps.columns == roots:
            return caps if long_paths else caps._replace(long_paths=False)
    return IndexCaps("custom", field_tokens, all_positions, long_paths, roots)


_caps = caps_from  # the name this had before the engine package was split


@contextlib.contextmanager
def one_view(engine: Any) -> Iterator[None]:
    """`with one_view(engine):` around the calls that make one query or one page: an
    engine that has `snapshot` (an optional method of `Engine`) answers them from one
    look at its indexes; for any other engine this does nothing. Not for a block that
    waits for new events: it may not see them until it ends."""
    opener = getattr(engine, "snapshot", None)
    if opener is None:
        yield
        return
    with opener():
        yield


def weakest_caps(many: Iterable[IndexCaps]) -> IndexCaps:
    """The capabilities every one of `many` has. A query over several indexes uses this."""
    items = list(many)
    if not items:
        return PROFILES[DEFAULT_PROFILE]
    columns = None  # type: Optional[set]
    for caps in items:
        roots = getattr(caps, "columns", None)
        if roots is not None:
            columns = set(roots) if columns is None else columns & set(roots)
    return caps_from(all(c.field_tokens for c in items), all(c.all_positions for c in items),
                     all(getattr(c, "long_paths", True) for c in items), columns)


# The kinds of value a dynamic field can hold in the engine. A string in RFC 3339 form is
# stored as an instant (`date`), not as text, which changes what text queries can find.
FIELD_KINDS = ("text", "int", "float", "bool", "date", "ip", "bytes", "other")
_ENGINE_KINDS = {"keyword": "text", "text": "text", "long": "int", "unsigned_long": "int",
                 "integer": "int", "short": "int", "byte": "int", "double": "float",
                 "float": "float", "half_float": "float", "scaled_float": "float",
                 "boolean": "bool", "date": "date", "date_nanos": "date", "ip": "ip",
                 "binary": "bytes"}


def field_kinds(caps: Any) -> Dict[str, Any]:
    """`{field: frozenset of FIELD_KINDS}` from an Elasticsearch-style `_field_caps`
    response."""
    found = {}  # type: Dict[str, Any]
    for name, types in ((caps or {}).get("fields") or {}).items():
        if isinstance(types, dict):
            found[name] = frozenset(_ENGINE_KINDS.get(kind, "other") for kind in types)
    return found


# ------------------------------------------------------------------ the contract

class Engine(Protocol):
    """What Trailgrep needs from a search engine. A provider implements all of it.

    In every method `name` is a Trailgrep index name (`aws-cloudtrail`), never the id
    the index has in the engine; the provider maps one to the other with
    `engine_index_id` and must never list, read or delete an index of another prefix.
    Times given as `start` and `end` are epoch seconds, start inclusive, end exclusive.
    Every failure is an `EngineError`, with `status` as that class describes; no other
    exception type may leave a provider for a fault of the engine.

    Events are flat JSON objects as `trailgrep.core.flatten` makes them. Each has
    `_time` (RFC 3339, the event's own time and the field every time range is applied
    to), `_ingest_time`, `_type`, `_id` and `_all` (the text of all values).

    Methods named in `OPTIONAL_METHODS` may be left out; that mapping says what callers
    do without each. An engine whose events can be searched as soon as `ingest` returns
    may say so with an attribute `commits_immediately = True`; a backfill then does not
    wait for the commit timeout before it reports.
    """

    #: The provider's name as the registry knows it, for example `quickwit`. Shown in
    #: status and health answers. A test double may leave it out.
    name: str
    #: True when a copy of this object sent to another process works there exactly as
    #: here: it holds an address and settings, not data or open handles of this
    #: process. A backfill then parses in worker processes, each with its own copy.
    #: False, or absent, makes a backfill use threads instead.
    process_safe: bool

    def search(self, indexes: List[str], body: Dict[str, Any],
               start: Optional[int] = None, end: Optional[int] = None) -> Dict[str, Any]:
        """Run one search over one or more indexes and return the engine's answer.

        `body` is an Elasticsearch-style search body with these keys: `query` (the
        clauses `bool`, `term`, `terms`, `match_phrase`, `wildcard`, `exists`, `range`,
        `match_all`, and `query_string` for `count_delete_query`), `size` (0 to
        `MAX_PAGE`), `sort`, `search_after`, `aggs` (`terms`, `date_histogram`, `min`,
        `max`, `sum`, `avg`, `stats`, `cardinality`, `percentiles`) and
        `track_total_hits`. `start` and `end` restrict the search to events whose
        `_time` is in `[start, end)`, in addition to `query` (`with_time_range`).

        Returns the Elasticsearch-style response: `hits.total.value`, `hits.hits` (each
        with `_source`, the stored event, and `sort` when the body sorts) and
        `aggregations` when the body asks for any. Raises EngineError when `indexes` is
        empty, with status 404 when one of them does not exist, and with status 400
        for a body the engine cannot run.
        """

    def snapshot(self) -> Any:
        """A context manager for the calls that belong to one query: `with
        engine.snapshot():` around them. Inside the block the engine may answer the
        calls of this thread from one look at its indexes and not look again for each
        call, which matters where a look is a request to a store that is far away.
        Events that arrive while the block is open may be left out of its answers;
        nothing else changes. Only for an engine that gains from it."""

    def list_indexes(self) -> List[str]:
        """The names of this deployment's indexes, sorted, without the prefix. Indexes
        of another prefix in the same engine are not listed."""

    def health(self) -> bool:
        """True when the engine answers. It never raises: an engine that cannot be
        reached is False. It must answer within a few seconds, because status pages and
        health checks call it."""

    def index_exists(self, name: str) -> bool:
        """Whether the index exists. Raises EngineError only when the engine could not
        be asked."""

    def index_uid(self, name: str) -> Optional[str]:
        """A text that is different for every time an index was created under this
        name; None when the engine cannot tell. Raises EngineError with status 404
        when the index does not exist. An index that was deleted and created again
        has another text, and so has an index of the same name in another engine:
        what was written down about the events of an index (how far an ingest job
        has got) is only true of the index with the text it was written down with."""

    def index_origins(self, name: str) -> List[Dict[str, Any]]:
        """The indexes this one is a copy of, nearest first:
        `[{"uid": text, "at": epoch seconds}]`; empty for an index that was not
        copied. `uid` is what `index_uid` answered for the index the events were
        copied from, in its own engine, and `at` says how much of that index is
        here: every event it held at that moment. The second entry is what the
        first one was copied from, and so on. Raises EngineError with status 404
        when the index does not exist. An index that was copied has another
        `index_uid` than the one it was copied from; this is how an ingest job
        knows that what it wrote down for that one, up to `at`, is true of the
        copy as well, and does not send it the same objects again."""

    def set_index_origins(self, name: str, origins: List[Dict[str, Any]]) -> None:
        """Keep `origins` (see `checked_origins`) as what `index_origins` answers
        from now on, in place of what it answered before. `engine.move` calls it
        once it has compared the copy with the index the events came from, and
        nothing else does: a copy that was not compared is not said to be one. The
        events and the other settings of the index are left as they are. Raises
        EngineError with status 404 when the index does not exist."""

    def legal_hold(self, name: str) -> Optional[Dict[str, Any]]:
        """The mark of a legal hold that is kept with the index itself, or None when
        it carries none: `reason`, `reference`, `by`, `at`, `until` and
        `retention_days`, as `set_legal_hold` was given them. The server keeps a hold
        in its store; the mark is how a hold outlives that store, which can be
        restored from a backup written before the hold. Raises EngineError with
        status 404 when the index does not exist."""

    def set_legal_hold(self, name: str, mark: Optional[Dict[str, Any]]
                       ) -> Optional[Dict[str, Any]]:
        """Keep `mark` with the index, where its events are, or remove the mark with
        None; return what the index carries afterwards. While an index carries a
        mark the provider removes nothing from it, for whoever asks: no event that
        is older than the retention period, no matching event, and not the index.
        The mark stays through every other change of the index's settings."""

    def create_index(self, name: str, commit_timeout_secs: int = 10,
                     retention_days: Optional[int] = None, exist_ok: bool = True,
                     profile: Optional[str] = None) -> None:
        """Create the index with the mapping Trailgrep events need.

        commit_timeout_secs: the longest the engine may hold an accepted event before
        a search finds it. retention_days: remove events older than this; None keeps
        them for ever. profile: a key of `PROFILES` (None is the default); it decides
        what `index_caps` answers afterwards. With `exist_ok` an existing index is left
        exactly as it is; without it an existing index is an EngineError. An unknown
        profile or an invalid name is an EngineError.
        """

    def index_caps(self, name: str) -> IndexCaps:
        """What the index can answer on its own, as it was created. The query compiler
        trusts this: it sends to the engine only what these capabilities say the index
        can answer, and checks the rest row by row. An engine without profiles returns
        `PROFILES["full"]`. Raises EngineError with status 404 for a missing index. A
        provider may remember the answer for `CAPS_CACHE_SECONDS`."""

    def field_types(self, indexes: List[str], fields: Optional[Iterable[str]] = None,
                    start: Optional[int] = None, end: Optional[int] = None) -> Dict[str, Any]:
        """The kinds of value each field holds: `{field: frozenset of FIELD_KINDS}`.

        fields: the fields to ask about (`*` wildcards allowed); None for every field.
        Only events of `[start, end)` are looked at. A field that is absent from the
        answer has no value in that range. The answer must come from index metadata,
        not from reading events, so that it is cheap; it may name a kind that only
        events outside the range have, and must never miss one that is inside. No
        index gives `{}`.
        """

    def delete_index(self, name: str, missing_ok: bool = True) -> None:
        """Remove the index and every event in it. A missing index is fine with
        `missing_ok` and an EngineError with status 404 without it."""

    def describe(self, name: str) -> Dict[str, Any]:
        """Statistics of the index, read from the engine without a search:
        `{"num_published_docs": events, "size_published_splits": bytes on disk,
        "min_timestamp": epoch seconds of the oldest event or None,
        "max_timestamp": epoch seconds of the newest event or None}`. With
        `size_published_docs_uncompressed` (bytes of the events before compression)
        the cost estimate of a query is closer. Other keys are ignored. Raises
        EngineError with status 404 for a missing index."""

    def ingest(self, name: str, events: Iterable[Dict[str, Any]], commit: str = "auto",
               retries: int = 60) -> Dict[str, int]:
        """Add events to the index and return `{"ingested": n, "rejected": m}`.

        `events` may be any iterable, of any length; the provider sends it in requests
        of at most `MAX_BATCH_BYTES` (`batches`). commit: `auto` returns once the engine
        accepted the events, and they are searchable within the index's commit timeout;
        `wait_for` returns once they are searchable; `force` makes them searchable now.
        Any other value is an EngineError. An event the engine cannot store (no valid
        `_time`) is counted in `rejected`, not raised. While the engine applies
        back-pressure (status 429 or 503) a request is tried again up to `retries`
        times before the EngineError is raised. When this raises, events of earlier
        requests of the same call may already be stored.
        """

    def retention(self, name: str) -> Optional[int]:
        """Whole days the engine keeps the events of the index, or None when it keeps
        them for ever. Read from the engine each time, not remembered."""

    def set_retention(self, name: str, days: Optional[int]) -> Optional[int]:
        """Change how long the engine keeps the events of an existing index; None keeps
        them for ever. Returns what the engine holds afterwards, read back from it.
        Anything but None or a whole number of days from 1 up is an EngineError."""

    def apply_retention(self, name: str, now: Optional[float] = None) -> int:
        """Remove the events of the index that are older than its retention period and
        return how many went; 0 when the index keeps its events for ever. `now` is
        epoch seconds, the present when left out. Only for an engine that does not
        remove old events by itself: the lifecycle service calls it once an hour for
        every index."""

    def delete_matching(self, name: str, query: str, start: Optional[int] = None,
                        end: Optional[int] = None) -> Dict[str, Any]:
        """Queue the removal of every event that matches `query` and is stored now.

        `query` is delete query text as `trailgrep.lifecycle.querytext` writes it; it
        carries the time range itself. `start` and `end` only help the engine find the
        data to rewrite and must not be relied on to protect an event outside them.
        The removal may happen later. Returns `{"opstamp": n, "create_timestamp": t}`:
        `opstamp` is a whole number that grows with every task of the index, and
        `splits` reports how far each part of the index has got. An engine that
        deletes at once still returns a growing opstamp.
        """

    def delete_tasks(self, name: str) -> List[Dict[str, Any]]:
        """The delete tasks of the index, oldest first:
        `[{"opstamp", "create_timestamp", "query"}]`, `query` as the engine holds it."""

    def splits(self, name: str) -> List[Dict[str, Any]]:
        """The parts of the index that hold events:
        `[{"split_id", "state", "delete_opstamp", "create_timestamp", "num_docs"}]`.
        A part has had every delete task up to its `delete_opstamp`; a deletion counts
        as applied once every part is at or past the task's opstamp. An engine without
        such parts reports the index as one part."""

    def count_delete_query(self, name: str, query: str, start: Optional[int] = None,
                           end: Optional[int] = None, within: Any = None) -> int:
        """How many events `delete_matching` with this query and time range would
        remove now. `within` is a query clause (as in `search`) the events must match
        as well. The text must be read by the same parser the delete uses, so that the
        count shown before a deletion is the number that goes."""

    def commit_timeout(self, name: str) -> float:
        """Seconds the engine may hold an accepted event of this index before a search
        finds it, read from the engine. Live tail waits this long before it trusts
        that a time range is complete. Raises EngineError with status 404 for a
        missing index."""


#: Contract methods a provider may leave out, each with what callers do without it.
#: Callers reach these with `getattr(engine, name, None)`.
OPTIONAL_METHODS = {
    "describe": "the in-memory engine of the tests has none; without it the index list, "
                "the health page and the cost estimate count events with a search and "
                "show no size on disk",
    "field_types": "without it the query compiler assumes a field may hold any kind of "
                   "value and checks more rows itself",
    "snapshot": "an engine that is asked over one connection gains nothing from it; "
                "without it every call of a query asks the engine as it is at that moment",
    "apply_retention": "an engine that removes old events by itself, as Quickwit does, "
                       "has none; without it the lifecycle service leaves the removal to "
                       "the engine",
    "legal_hold": "an engine that keeps no mark of a legal hold with the index has none; "
                  "without it a hold is known to the server's store alone, and one that "
                  "was placed after a backup is not known after a restore of that backup",
    "set_legal_hold": "as for `legal_hold`: without it a hold is written to the store "
                      "of the server only",
    "index_uid": "an engine that cannot tell an index from one that was created again "
                 "under its name has none, or answers None; without it an ingest job "
                 "trusts what it wrote down about an index for as long as an index of "
                 "that name exists",
    "index_origins": "an engine with no place to keep where an index was copied from has "
                     "none; without it `trailgrep engine move` keeps that in the data "
                     "directory, and an ingest job that works with another data directory "
                     "sends the copy every object again",
    "set_index_origins": "the other half of `index_origins`: an engine has both or "
                         "neither, and without it a move says in its report that the "
                         "engine could not be told where the index came from",
}  # type: Dict[str, str]

#: The most indexes `index_origins` names: the nearest ones. An index that went back
#: and forth between two engines more often than this forgets where it first was.
MAX_ORIGINS = 16


def checked_origins(origins: Any) -> List[Dict[str, Any]]:
    """What `set_index_origins` keeps for `origins`: the first `MAX_ORIGINS` entries,
    each as `{"uid": text, "at": epoch seconds}`. Raises EngineError when it is not a
    list of such entries: a `uid` that is no text or empty, an `at` that is no number."""
    if not isinstance(origins, (list, tuple)):
        raise EngineError("the origins of an index are a list, not %r" % (origins,), status=400)
    kept = []  # type: List[Dict[str, Any]]
    for entry in origins:
        uid = entry.get("uid") if isinstance(entry, dict) else None
        at = entry.get("at") if isinstance(entry, dict) else None
        if not isinstance(uid, str) or not uid or isinstance(at, bool) \
                or not isinstance(at, (int, float)) or at != at:
            raise EngineError("an origin of an index is {\"uid\": text, \"at\": epoch "
                              "seconds}, not %r" % (entry,), status=400)
        kept.append({"uid": uid, "at": float(at)})
    return kept[:MAX_ORIGINS]


# ------------------------------------------------------------------ helpers for providers

def with_time_range(body: Dict[str, Any], start: Optional[int],
                    end: Optional[int]) -> Dict[str, Any]:
    """Return a copy of `body` whose query is restricted to `[start, end)` on `_time`."""
    if start is None and end is None:
        return body
    bounds: Dict[str, Any] = {}
    if start is not None:
        bounds["gte"] = _rfc3339_seconds(start)
    if end is not None:
        bounds["lt"] = _rfc3339_seconds(end)
    out = dict(body)
    original = body.get("query") or {"match_all": {}}
    out["query"] = {"bool": {"filter": [original, {"range": {"_time": bounds}}]}}
    return out


def _rfc3339_seconds(epoch: int) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(epoch)))


def batches(events: Iterable[Dict[str, Any]], max_bytes: int = MAX_BATCH_BYTES) -> Iterable[bytes]:
    """Group events into newline-delimited JSON payloads no larger than `max_bytes`."""
    lines: List[bytes] = []
    size = 0
    for event in events:
        line = json.dumps(event, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        if lines and size + len(line) + 1 > max_bytes:
            yield b"\n".join(lines)
            lines, size = [], 0
        lines.append(line)
        size += len(line) + 1
    if lines:
        yield b"\n".join(lines)
