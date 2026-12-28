"""Running one search over the segments of some indexes.

    plan the body            `fake.plan_search`: the same checks and the same matchers
                             the in-memory engine of the tests uses
    find the need            `prune.need_of`, `prune.time_bounds`
    pick the chunks          per segment: the chunks in the time range, then those the
                             token index and the `_type` lists leave
    read the chunks          best time first; in each, the rows the need leaves are
                             decoded and checked with the query itself
    answer                   `fake.respond`

Three things keep a search over many events small. The page of hits is cut back to
`size` documents as the chunks are read, and once it is full a chunk whose times
cannot enter it is not read at all. A search that does not ask for the exact number of
hits (`track_total_hits` is not true) stops there, and says so with `relation: gte`,
as Quickwit does. A chunk that lies wholly inside the time range of a query that asks
for nothing else is counted from its footer. Aggregations get one small object per
distinct combination of the values they read (`rows.ThinDoc`), not one per event.

Rows are built only when they are returned. A query is first checked by column: the
matcher runs on a narrow document that holds only the fields it asks for, once for
every distinct combination of their values, and its answer is kept for the rows that
share the combination. Where the reader can say which rows share a combination
(`NativeChunk.keys`), no row is looked at for it: the matcher is asked once per
combination of the chunk, and the aggregations take their documents the same way. A matcher that asks for more than columns can give (the fields
below a name, the long values) gets the rows themselves; the answer is the same
either way, because the narrow document refuses what it cannot answer exactly.
Aggregations read their fields by column too.

A clause on the text of the whole event (`_all`) is true when one entry of that text
satisfies it, and nearly every entry is a value of the event or follows from one. So
such a clause is asked of the values that hold its words (`Chunk.holders`), once per
distinct value: a row with a value that satisfies the clause satisfies it, and a row
that does not hold the words cannot. A row that holds the words in no value that takes
the clause is false for it too, unless something other than a value could take it: a
copy with the letters outside ASCII folded, a key the engine is not sure about, a row
that is not kept by column, or (for a clause made of digits only) a timestamp in the
spelling it is stored in. Those rows are built and checked whole, and so is every row
of a chunk in which some row keeps an `_all` of its own. The narrow document of the
other rows gets the entries that took its clauses as its whole text, which gives every
clause on `_all` the answer it has for the row.
"""

from __future__ import annotations

import heapq
import json
import os
import re
import threading
import time
from array import array
from collections import Counter, OrderedDict
from itertools import compress
from typing import (Any, Callable, Dict, FrozenSet, Iterable, List, Optional, Sequence, Set,
                    Tuple)

from ..fake import (SearchPlan, _Doc, _I64, _INTERVAL, _INTERVAL_MS, _exact_nanos, _kind,
                    _nanos, _tokens, compile_query, page_of, respond)
from .prune import (ANY, NONE, chunk_mask, first_of, need_of, needles_of, row_candidates,
                    strip_time, time_bounds, tokens_of)
from ... import searchguard, searchlimits
from .. import EngineError
from ...core.flatten import (ALL_FIELD, LONG_FIELD, LONG_VALUE_BYTES, NOT_IN_ALL, RESERVED,
                             _ASCII_LONG_RUN, all_values, is_long_value)
from ...core.timeutil import event_id
from .rows import (EXTRA_ALL, FULL_ALL, ID_PLACE, LONG_KEY, LONG_PATHS, ROW_NUMBER, ROW_ORIGIN,
                   LazyDoc, ThinDoc, agg_fields, leaves_at)
from .remote import warm, warm_token_indexes
from .segment import ChunkInfo, Segment, Vanished
from .weighted import aggregate, compile_aggs

__all__ = ["run", "matching_rows", "matching_ordinals", "only_time", "Source", "Job",
           "scan_chunk", "page_rows", "group_values", "GROUP_VALUES_VARIABLE",
           "DEFAULT_GROUP_VALUES", "MOST_GROUP_VALUES"]

#: A page is cut back to `size` documents when it holds this many times `size`.
_PAGE_SLACK = 4
#: A page in time order that its first chunks do not fill is read by the worker
#: processes, this many chunks at a time for each of them.
_BATCH_PER_WORKER = 4
#: The most fields a matcher is followed over before its rows are read instead, and the
#: most answers kept for it.
_MAX_FIELDS = 12
_MAX_KNOWN = 200000
#: A chunk with more distinct combinations of leaves in the fields of a matcher than
#: this is not asked combination by combination when the needles of the query leave
#: rows out: those rows are asked. Asking a combination took about 3 microseconds and
#: looking for a needle in a chunk of 8,000 events 3 to 9 milliseconds where this was
#: measured, so the two cost the same at one to three thousand combinations.
#: `TRAILGREP_CHUNK_GROUP_VALUES` sets it, from 0 (the rows the needles leave are always
#: the ones asked) to a million. It is read once, when the program starts, by every
#: process that searches; it changes no answer.
GROUP_VALUES_VARIABLE = "TRAILGREP_CHUNK_GROUP_VALUES"
DEFAULT_GROUP_VALUES = 2048
MOST_GROUP_VALUES = 1000000


def group_values() -> int:
    """What `TRAILGREP_CHUNK_GROUP_VALUES` says: a whole number from 0 to
    `MOST_GROUP_VALUES`, and the default when it is unset or is not a number."""
    text = (os.environ.get(GROUP_VALUES_VARIABLE) or "").strip()
    try:
        value = int(text) if text else DEFAULT_GROUP_VALUES
    except ValueError:
        return DEFAULT_GROUP_VALUES
    return max(0, min(value, MOST_GROUP_VALUES))


_CROWDED = group_values()
#: `the text of a time -> its nanoseconds`, shared by every search of the process.
_TIMES: Dict[str, Optional[int]] = {}

#: `(index name, segment, chunk ordinal, place of the index among those searched)`
Target = Tuple[str, Segment, int, int]
#: One index: its name and its live segments.
Source = Tuple[str, Sequence[Segment]]


def only_time(query: Any) -> bool:
    """True when the query asks for nothing but a time range on `_time`: every event of
    a chunk that lies inside the range matches it."""
    if not isinstance(query, dict) or len(query) != 1:
        return False
    kind, body = next(iter(query.items()))
    if kind == "match_all":
        return body == {}
    if kind == "range":
        return isinstance(body, dict) and list(body) == ["_time"]
    if kind == "bool" and isinstance(body, dict):
        if set(body) - set(("must", "filter")):
            return False
        for key in ("must", "filter"):
            clauses = body.get(key, [])
            for clause in ([clauses] if isinstance(clauses, dict) else clauses):
                if not only_time(clause):
                    return False
        return True
    return False


def _bits(mask: int) -> Iterable[int]:
    ordinal = 0
    while mask:
        if mask & 1:
            yield ordinal
        mask >>= 1
        ordinal += 1


def targets(sources: Sequence[Source], need: Any, low: Optional[int], high: Optional[int],
            token_hash: Callable[[str], int]) -> List[Target]:
    """The chunks that can hold a match, after the time range, the token index and the
    `_type` lists had their say."""
    out: List[Target] = []
    if need == NONE:
        return out
    masks = [[segment.in_time(low, high) for segment in segments] for _, segments in sources]
    if need != ANY:
        # In a bucket the token indexes are asked in two steps, each fetched side by
        # side: first for the tokens of `first_of`, then, where those were found, for
        # the others. A segment that does not hold the first ones is asked no more.
        first = first_of(need)
        for part in (first, need) if first != need else (need,):
            hashes = [token_hash(token) for token in tokens_of(part)]
            if hashes:
                warm_token_indexes([segment for (_, segments), found in zip(sources, masks)
                                    for segment, mask in zip(segments, found)
                                    if mask and segment.remote is not None], hashes)
            for (_, segments), found in zip(sources, masks):
                for place, segment in enumerate(segments):
                    if found[place]:
                        found[place] = _chunk_mask(segment, part, found[place], token_hash)
    for position, (index, segments) in enumerate(sources):
        for segment, mask in zip(segments, masks[position]):
            searchguard.check()
            for ordinal in _bits(mask):
                out.append((index, segment, ordinal, position))
    return out


def _chunk_mask(segment: Segment, need: Any, within: int,
                token_hash: Callable[[str], int]) -> int:
    """The chunks of `within` that can hold an event with this need. The token index is
    opened when a token is asked for: a need of `_type` values alone reads none."""
    def lookup(token: str) -> int:
        return segment.token_index().lookup(token_hash(token))

    try:
        return chunk_mask(need, lookup, segment.types_mask, within)
    except ValueError as err:
        raise EngineError("chunk engine: the token index of %s cannot be read: %s"
                          % (segment.path, err))


def matching_rows(chunk: Any, info: ChunkInfo, index: str, need: Any,
                  matcher: Optional[Callable[[Any], bool]]) -> List[LazyDoc]:
    """The documents of one decoded chunk that match, in row order. No matcher: every
    row matches."""
    view = _View(chunk, info, index)
    if matcher is None:
        return view.docs(None)
    rows, docs = _match(view, need, _Memo(matcher))
    return docs if docs is not None else view.docs(rows)


def matching_ordinals(chunk: Any, info: ChunkInfo, index: str, need: Any,
                      matcher: Callable[[Any], bool]) -> List[int]:
    """The rows of one decoded chunk that match, as their places in the chunk."""
    return _match(_View(chunk, info, index), need, _Memo(matcher))[0]


class _Beyond(Exception):
    """A matcher asked a narrow document for what columns cannot answer exactly."""


class _Need(Exception):
    """A matcher asked a narrow document for a field it does not hold yet."""

    def __init__(self, name: Any) -> None:
        Exception.__init__(self, name)
        self.name = name


def _refuse(*_args: Any, **_kwargs: Any) -> Any:
    raise _Beyond()


class _Leaves(object):
    """The leaves of the fields a narrow document holds. Asking for another field
    raises `_Need`, and anything that would look at all fields raises `_Beyond`."""

    __slots__ = ("held",)

    def __init__(self, held: Dict[str, List[Any]]) -> None:
        self.held = held

    def get(self, name: Any, default: Any = None) -> Any:
        try:
            found = self.held[name]
        except KeyError:
            raise _Need(name)
        return found if found else default

    __iter__ = __len__ = __contains__ = __getitem__ = keys = items = values = _refuse


class _Narrow(object):
    """A document that holds only the fields a matcher asked for so far. It answers
    what `fake._Doc` answers from those fields, with the same code, and refuses the
    rest: the whole text of the event, the long values, the fields below a name."""

    __slots__ = ("leaves", "_token_cache", "all_tokens")

    def __init__(self, held: Dict[str, List[Any]]) -> None:
        self.leaves = _Leaves(held)
        self._token_cache: Dict[str, Any] = {}

    # `_all` reads `all_tokens`: refused, unless `_by_column` set it to the entries
    # that took the query's clauses on `_all`.
    text_tokens = _Doc.text_tokens
    raw_values = _Doc.raw_values        # `_long` reads `long_values`, which is refused
    column = _Doc.column

    def present(self, name: str) -> bool:
        if self.column(name):
            return True
        raise _Beyond()                 # the fields below `name` are not in a column

    def datetime(self, name: str) -> Optional[int]:
        if name != "_time":
            raise _Beyond()
        leaves = self.leaves.get("_time", ())
        if len(leaves) != 1 or type(leaves[0]) is not str:
            raise _Beyond()
        return _nanos(leaves[0])

    def __getattr__(self, name: str) -> Any:
        raise _Beyond()


class _Entry(object):
    """Some entries of an event's `_all` as a document: all that a clause on `_all`
    reads."""

    __slots__ = ("all_tokens",)

    def __init__(self, entries: Sequence[str]) -> None:
        self.all_tokens = [_tokens(entry) for entry in entries]

    text_tokens = _Doc.text_tokens

    def __getattr__(self, name: str) -> Any:
        raise _Beyond()


class _Clause(object):
    """One clause of a query on `_all`: its matcher, the needles a value must hold to
    satisfy it, whether the stored spelling of a timestamp could satisfy it, and its
    answers by value."""

    __slots__ = ("matcher", "needles", "dates", "known", "quick")

    def __init__(self, matcher: Callable[[Any], bool], needles: List[bytes],
                 dates: bool, quick: Any = None) -> None:
        self.matcher = matcher
        self.needles = needles
        self.dates = dates
        self.known: Dict[Any, Optional[Tuple[str, ...]]] = {}
        #: Answers the clause for one entry of ASCII characters (`_quick_phrase`).
        self.quick = quick

    def takes(self, text: str, value: bool) -> Optional[Tuple[str, ...]]:
        """The entries of `_all` that `text` gives, when one of them satisfies the
        clause; None when none does. `text` is a value of the event (`value`), which
        gives itself and what `all_values` makes of it, or an entry as it stands."""
        key: Any = text if value else (text,)
        try:
            return self.known[key]
        except KeyError:
            pass
        entries: Tuple[str, ...] = (text,)
        size = len(text)
        plain = text.isascii()
        if value and not (plain and not (20 <= size <= 50 and text[4] == "-" and text[7] == "-")
                          and (size <= 200 or _ASCII_LONG_RUN.search(text) is None)):
            # Not plain text: `_all` may hold more than the value itself (a timestamp
            # in the stored spelling, the parts of a very long token).
            entries = tuple(all_values({"v": text}))
            plain = False
        if plain and self.quick is not None:
            found = entries if self.quick(text) else None
        else:
            found = entries if self.matcher(_Entry(entries)) else None
        if len(self.known) >= _MAX_KNOWN:
            self.known.clear()
        self.known[key] = found
        return found


#: The kinds of clause `_all_clauses` knows the reading of.
_LEAF_KINDS = ("match_phrase", "term", "terms", "wildcard", "range")


def _find_all(query: Any, found: List[Any]) -> bool:
    """Collect the clauses of a query that are on `_all`. False when a part of the
    query is of a kind whose reading is not known here: it might read `_all` too."""
    if not isinstance(query, dict) or len(query) != 1:
        return False
    kind, body = next(iter(query.items()))
    if kind == "match_all":
        return True
    if not isinstance(body, dict):
        return False
    if kind == "bool":
        for key, clauses in body.items():
            if key == "minimum_should_match":
                continue
            if key not in ("must", "filter", "should", "must_not"):
                return False
            for clause in ([clauses] if isinstance(clauses, dict) else clauses):
                if not _find_all(clause, found):
                    return False
        return True
    if kind == "exists":
        return body.get("field") != ALL_FIELD
    if kind not in _LEAF_KINDS or len(body) != 1:
        return False
    if next(iter(body)) == ALL_FIELD:
        if kind == "range":
            return False
        found.append(query)
    return True


def _date_could_take(clause: Dict[str, Any], needles: List[bytes]) -> bool:
    """Could the stored spelling of a timestamp satisfy a clause on `_all` when the
    timestamp as it was written does not hold the needles? `_all` has both spellings
    (`core.flatten.all_values`), and a row keeps the written one. The stored one is
    `2026-12-20T10:00:00.5Z`: digits, `t` and `z`, and never three tokens in a row
    that are digits only (`2026`, `12`, `20t10`, `00`, `00`, `5z`)."""
    for needle in needles:
        if needle.strip(b"0123456789tz"):
            return False
    kind, body = next(iter(clause.items()))
    if kind == "match_phrase":
        value = body[ALL_FIELD]
        if isinstance(value, dict):
            value = value.get("query")
        tokens = _tokens(value) if isinstance(value, str) else []
        if len(tokens) >= 3 and all([type(token) is str and token.isdigit()
                                     for token in tokens]):
            return False
    return True


def _quick_phrase(clause: Dict[str, Any]) -> Optional[Callable[[str], bool]]:
    """A test for a `match_phrase` on `_all` that is true for an entry of ASCII
    characters exactly when the tokens of the entry hold the phrase; None for another
    clause and for a phrase with a token outside ASCII.

    In ASCII text a token is a longest run of letters and digits, compared without
    case, so the phrase is there when its tokens stand in a row with nothing but other
    characters between them and around them. A run that is dropped for its length
    (`_tokens`) is longer than any token of a phrase, and stands between its
    neighbours here as it does there."""
    kind, body = next(iter(clause.items()))
    if kind != "match_phrase":
        return None
    value = body[ALL_FIELD]
    if isinstance(value, dict):
        value = value.get("query")
    if not isinstance(value, str):
        return None
    phrase = _tokens(value)
    if not phrase or None in phrase or not all([token.isascii() and token.isalnum()
                                                for token in phrase]):
        return None
    # The pattern starts with the letters of the first token, which is what makes the
    # search quick; the character before a find is looked at by hand.
    search = re.compile("[^0-9a-z]+".join([re.escape(token) for token in phrase])
                        + "(?![0-9a-z])").search

    def holds(text: str) -> bool:
        text = text.lower()
        at = 0
        while True:
            found = search(text, at)
            if found is None:
                return False
            at = found.start()
            if at == 0 or not text[at - 1].isalnum():
                return True
            at += 1

    return holds


def _alone(query: Any, found: List[Any]) -> bool:
    """Collect the clauses on `_all` of a query that is nothing but such clauses under
    `must` and `filter`, beside clauses that match everything. False for any other
    query. With one clause collected, the query is true exactly when that clause is."""
    if not isinstance(query, dict) or len(query) != 1:
        return False
    kind, body = next(iter(query.items()))
    if kind == "match_all":
        return body == {}
    if not isinstance(body, dict):
        return False
    if kind == "bool":
        for key, clauses in body.items():
            if key not in ("must", "filter"):
                return False
            if isinstance(clauses, dict):
                clauses = [clauses]
            if not isinstance(clauses, list):
                return False
            for clause in clauses:
                if not _alone(clause, found):
                    return False
        return True
    if kind in _LEAF_KINDS and kind != "range" and len(body) == 1 \
            and next(iter(body)) == ALL_FIELD:
        found.append(query)
        return True
    return False


def _all_clauses(query: Any) -> Optional[List[_Clause]]:
    """The clauses of a query on `_all`, when each of them can be asked of single
    values; None when the query has none, or one that names no needle (a pattern of
    wildcards only, a choice between words, words outside ASCII)."""
    found: List[Any] = []
    try:
        if not _find_all(query, found) or not found:
            return None
        out = []
        for clause in found:
            needles = needles_of(need_of(clause))
            if not needles:
                return None
            out.append(_Clause(compile_query(clause), needles,
                               _date_could_take(clause, needles), _quick_phrase(clause)))
    except (EngineError, TypeError, ValueError, KeyError):
        return None
    return out


def _entry_of(leaf: Any) -> Optional[str]:
    """The entry of `_all` a leaf of an event gives (`core.flatten`), None for none."""
    kind = type(leaf)
    if kind is str:
        return leaf or None
    if kind is bool:
        return "true" if leaf else "false"
    if kind is int:
        return str(leaf)
    if kind is float:
        return repr(leaf)
    return None


#: What `_gives_entries` says about the leaves under some keys.
_NOT, _VALUE, _ENTRY, _UNSURE = 0, 1, 2, 3
#: The engine's own keys in a row that are no text of the event.
_OWN_KEYS = (LONG_PATHS, ID_PLACE, ROW_ORIGIN, ROW_NUMBER)


def _gives_entries(path: Tuple[Any, ...]) -> int:
    """How the leaves under some keys are in an event's `_all`: `_VALUE` when each is
    a value of the event that is searched, `_ENTRY` when each is an entry as it stands
    (what a row keeps beside its values), `_NOT` when they are not in it (the fields
    that are not searched, the engine's own numbers), and `_UNSURE` for everything
    this cannot say: a row with such a leaf is read."""
    if not path or type(path[0]) is not str:
        return _UNSURE
    top = path[0]
    if top == EXTRA_ALL:
        return _ENTRY if len(path) == 1 else _UNSURE
    if top in _OWN_KEYS or top in NOT_IN_ALL:
        return _NOT if len(path) == 1 else _UNSURE
    if not top or top[0] == "\x00" or top == ALL_FIELD:
        return _UNSURE
    return _VALUE


def _taken(view: "_View", clauses: List[_Clause], cache: Dict[bytes, List[int]]
           ) -> Optional[Tuple[List[Dict[int, Tuple[str, ...]]], set]]:
    """For each clause on `_all`, the rows it is true for because of one value, with
    the entries that value gives; and the rows that only reading them can settle.
    A row in neither is false for the clause. None for a chunk that cannot say (no
    columns, or rows that keep an `_all` of their own)."""
    chunk = view.chunk
    holders = getattr(chunk, "holders", None)
    if holders is None or FULL_ALL in chunk.top_keys():
        return None
    loose = set(chunk.loose_rows())
    taken: List[Dict[int, Tuple[str, ...]]] = []
    unsure: set = set()
    for clause in clauses:
        # The rows that hold every needle somewhere: wanted only where a row can be
        # true for the clause without a value of its own that takes it.
        rows: Optional[List[int]] = None
        if clause.dates:
            for needle in clause.needles:
                found = cache.get(needle)
                if found is None:
                    found = cache[needle] = chunk.find(needle)
                if rows is None:
                    rows = found
                else:
                    keep = set(found)
                    rows = [row for row in rows if row in keep]
                if not rows:
                    break
        took: Dict[int, Tuple[str, ...]] = {}
        if rows is None or rows:
            doubtful: set = set()
            takes = clause.takes
            for path, leaves, places in holders(clause.needles):
                gives = _gives_entries(path)
                if gives == _NOT:
                    continue
                if gives == _UNSURE:
                    doubtful.update(places)
                    continue
                value = gives == _VALUE
                for leaf, row in zip(leaves, places):
                    if row in took:
                        continue
                    entry = _entry_of(leaf) if value else (leaf if type(leaf) is str else None)
                    if entry is None:
                        doubtful.add(row)
                        continue
                    entries = takes(entry, value)
                    if entries is not None:
                        took[row] = entries
            if clause.dates:
                unsure.update([row for row in rows or () if row not in took])
            else:
                # A row that is not kept by column has no value `holders` names.
                unsure.update(loose)
                unsure.update([row for row in doubtful if row not in took])
        taken.append(took)
    return taken, unsure


class _Memo(object):
    """One matcher, the fields it was found to read, and its answers by their values.
    The answers hold for every chunk of every index: a matcher reads nothing else.
    With the query the matcher was compiled from, its clauses on `_all` are asked of
    single values (`_taken`)."""

    __slots__ = ("matcher", "fields", "known", "off", "wide", "clauses", "alone", "exact_id")

    def __init__(self, matcher: Callable[[Any], bool], query: Any = None) -> None:
        self.matcher = matcher
        # A direct, case-sensitive ID lookup has virtually no repeated values.
        # Only handle the bare string form. Compound clauses still use matcher.
        term = query.get("term") if isinstance(query, dict) and len(query) == 1 else None
        uid = term.get("_id") if isinstance(term, dict) and len(term) == 1 else None
        self.exact_id = uid if type(uid) is str else None
        self.fields: List[str] = []
        self.known: Dict[Any, bool] = {}
        self.off = False             # the matcher needs the rows themselves
        self.wide = True             # the columns answer for every row of a chunk
        self.clauses = _all_clauses(query) if query is not None else None
        #: The query is one clause on `_all` and nothing else.
        only: List[Any] = []
        self.alone = self.clauses is not None and len(self.clauses) == 1 \
            and _alone(query, only) and len(only) == 1


#: A clause that is false for every event.
_NOTHING: Dict[str, Any] = {"bool": {"must": [{"match_all": {}}],
                                     "must_not": [{"match_all": {}}]}}


def _long_of(kind: str, body: Dict[str, Any]) -> Optional[List[str]]:
    """The fields a clause asks `_long` for (does this event hold a long value in one
    of them?), when the clause is a `term` or a `terms` on `_long` with the names as
    they are written; None for any other clause."""
    if kind not in ("term", "terms") or len(body) != 1 or LONG_FIELD not in body:
        return None
    asked = body[LONG_FIELD]
    if kind == "term":
        return [asked] if type(asked) is str else None
    if type(asked) is list and asked and all([type(name) is str for name in asked]):
        return list(asked)
    return None


def _long_asked(query: Any, found: List[str]) -> None:
    """Collect the fields that the clauses of a query ask `_long` for (`_long_of`)."""
    if not isinstance(query, dict) or len(query) != 1:
        return
    kind, body = next(iter(query.items()))
    if not isinstance(body, dict):
        return
    if kind == "bool":
        for key, clauses in body.items():
            if isinstance(clauses, dict):
                _long_asked(clauses, found)
            elif isinstance(clauses, list):
                for clause in clauses:
                    _long_asked(clause, found)
        return
    for name in _long_of(kind, body) or ():
        if name not in found:
            found.append(name)


#: A clause that is true for every event.
_ANYTHING: Dict[str, Any] = {"match_all": {}}


def _long_settled(query: Any, held: FrozenSet[str]) -> Any:
    """The query with every clause that asks `_long` for fields (`_long_of`) replaced
    by its answer for an event that holds a long value in the fields `held` and in no
    other field the query asks for: a clause that is true, or one that is false. For
    such an event the result matches when the query does, and no longer reads `_long`."""
    if not isinstance(query, dict) or len(query) != 1:
        return query
    kind, body = next(iter(query.items()))
    if not isinstance(body, dict):
        return query
    if kind == "bool":
        out: Dict[str, Any] = {}
        for key, clauses in body.items():
            if isinstance(clauses, dict):
                out[key] = _long_settled(clauses, held)
            elif isinstance(clauses, list):
                out[key] = [_long_settled(clause, held) for clause in clauses]
            else:
                out[key] = clauses
        return {"bool": out}
    asked = _long_of(kind, body)
    if not asked:
        return query
    return _ANYTHING if any([name in held for name in asked]) else _NOTHING


#: The most fields a query may ask `_long` for and still have them settled by leaf.
_MAX_LONG = 3
_NONE: FrozenSet[str] = frozenset()


def _odd_long(name: str) -> bool:
    """A name that a row can list in `_long` without a leaf of the row saying so: the
    text of a list item that is no leaf (nothing, an object, a list)."""
    return name in ("", "None") or name[0] in "{[" or "\x00" in name


def _long_rows(view: "_View", names: Sequence[str]
               ) -> Optional[Tuple[Set[int], Dict[int, FrozenSet[str]]]]:
    """Which of `names` the rows of a chunk hold in `_long`, as `rows.long_paths_of`
    reads it, without building the rows: for each row that holds some, those it holds;
    and beside them the rows this cannot say it for, which have to be read.

    A row can list its long values itself: in a `_long` of the event, which ingest
    writes, or else in the list a row keeps when the stored event would give another
    one. Such a list is read as it is stored. For every other row the long values
    follow from its leaves: a name is among them when a string of 255 bytes or more
    is in that field or in one below it (`flatten.long_value_paths`). The rows that
    cannot be told are those that are not kept by column and those whose list is not
    one of scalars. None when the chunk has no columns to ask."""
    chunk = view.chunk
    fields = getattr(chunk, "fields", None)
    listed = getattr(chunk, "top_values", None)
    if fields is None or listed is None:
        return None
    wanted = frozenset(names)
    given, nested, _ = listed(LONG_FIELD)       # anything but a list is not a claim
    kept, kept_nested, kept_other = listed(LONG_PATHS)
    unsure: Set[int] = set(chunk.loose_rows())
    unsure.update(nested, kept_nested, kept_other)
    found: Dict[int, Set[str]] = {}
    for ordinal, items in given.items():
        held = set([text for text in [item if type(item) is str else str(item)
                                      for item in items] if text in wanted])
        if held:
            found[ordinal] = held
    for ordinal, items in kept.items():
        if ordinal not in given:
            held = set([item for item in items if type(item) is str and item in wanted])
            if held:
                found[ordinal] = held
    own = set(given)
    own.update(kept)
    own.update(unsure)
    for path in fields():
        if path in RESERVED or path == LONG_FIELD or path.startswith(LONG_FIELD + "."):
            continue                    # as `long_value_paths` leaves them out
        over = [name for name in names if path == name or path.startswith(name + ".")]
        if not over:
            continue
        column = view.column(path)
        if column is None:
            return None
        for ordinal, leaves in enumerate(column):
            for leaf in leaves:
                if type(leaf) is str and len(leaf) * 4 >= LONG_VALUE_BYTES \
                        and is_long_value(leaf):
                    if ordinal not in own:
                        held = found.get(ordinal)
                        if held is None:
                            found[ordinal] = set(over)
                        else:
                            held.update(over)
                    break
    return unsure, dict([(ordinal, frozenset(held)) for ordinal, held in found.items()
                         if ordinal not in unsure])


class _Memos(object):
    """The matchers of one search, one per kind of chunk.

    A chunk that lies wholly inside the time range is checked without the time: its
    rows then differ in fewer things, and one answer serves more of them.

    A query that asks whether an event holds a long value in a field (`_long`, which
    the query compiler puts beside a pattern on a field, since a long value is in no
    column of the other engines) cannot be answered from columns as it is written.
    Two things keep such a query off the rows. The token index has a key for every
    field that holds a long value in some event of a chunk: in a chunk without the
    key the clause is false. In a chunk with it, the leaves of the field say which
    rows hold a long value in it (`_long_rows`). Either way the clause is settled
    before the matcher runs: the query is compiled once with the clause true and once
    with it false (`_long_settled`), each is asked of the chunk by column, and a row
    takes the answer of the one that is right for it. Only a row whose long values
    cannot be told without it is read."""

    def __init__(self, plan: SearchPlan, token_hash: Optional[Callable[[str], int]]) -> None:
        stripped = strip_time(plan.query)
        self.outer = _Memo(plan.matcher, plan.query)
        self.inner = self.outer if stripped is plan.query \
            else _Memo(compile_query(stripped), stripped)
        self._queries = (plan.query, stripped)
        self._hash = token_hash
        #: The fields the query asks `_long` for.
        self.long: List[str] = []
        if token_hash is not None:
            _long_asked(plan.query, self.long)
        #: The leaves of a row say which of them it holds (`_long_rows`). Not for a
        #: name no leaf tells, and not for more names than a few: every set of them
        #: that rows hold is a matcher of its own.
        self._by_leaf = len(self.long) <= _MAX_LONG \
            and not any([_odd_long(name) for name in self.long])
        self._masks: Dict[Tuple[str, str], int] = {}
        self._settled: Dict[Tuple[bool, FrozenSet[str]], _Memo] = {}

    def _held(self, segment: Segment, name: str) -> int:
        """A bitmap of the chunks of a segment that can hold a long value in a field."""
        key = (segment.id, name)
        mask = self._masks.get(key)
        if mask is None:
            try:
                mask = segment.token_index().lookup(self._hash(LONG_KEY + name))
            except ValueError as err:
                raise EngineError("chunk engine: the token index of %s cannot be read: %s"
                                  % (segment.path, err))
            self._masks[key] = mask
        return mask

    def _for(self, inside: bool, held: FrozenSet[str]) -> _Memo:
        """The matcher of the query for the events that hold a long value in the
        fields `held` and in no other field it asks for."""
        memo = self._settled.get((inside, held))
        if memo is None:
            query = _long_settled(self._queries[1 if inside else 0], held)
            memo = self._settled[(inside, held)] = _Memo(compile_query(query), query)
        return memo

    def match(self, view: "_View", need: Any, segment: Segment, ordinal: int, within: bool
              ) -> Tuple[List[int], Optional[List[LazyDoc]]]:
        """The rows of one chunk that match, as `_match` gives them; `within`: the
        chunk lies inside the time range."""
        inside = within and self.inner is not self.outer
        base = self.inner if inside else self.outer
        if not self.long:
            return _match(view, need, base)
        names = [name for name in self.long if self._held(segment, name) >> ordinal & 1]
        if not names:
            return _match(view, need, self._for(inside, _NONE))
        told = _long_rows(view, names) if self._by_leaf else None
        if told is None:
            return _match(view, need, base)
        unsure, holds = told
        if 2 * len(unsure) > view.count:
            return _match(view, need, base)
        if not unsure and not holds:
            return _match(view, need, self._for(inside, _NONE))
        found = [row for row in _match(view, need, self._for(inside, _NONE))[0]
                 if row not in holds and row not in unsure]
        for held in set(holds.values()):
            found.extend([row for row in _match(view, need, self._for(inside, held))[0]
                          if holds.get(row) == held])
        if unsure:
            # A row that could not be told is asked the query as it is written.
            picked = sorted(unsure)
            matcher = base.matcher
            found.extend([row for row, doc in zip(picked, view.docs(picked)) if matcher(doc)])
        found.sort()
        return found, None


def _typed(leaves: List[Any]) -> Tuple[Any, ...]:
    """A key for leaves that are not all strings: `1`, `1.0` and `True` are equal and
    are not the same leaf, and neither are `0.0` and `-0.0`."""
    return (tuple(leaves), tuple([type(leaf) for leaf in leaves]),
            tuple([repr(leaf) for leaf in leaves if type(leaf) is float]))


class _View(object):
    """One decoded chunk, read by column where its format can."""

    __slots__ = ("chunk", "base", "origins", "index", "count", "_columns", "_plain",
                 "_times", "_seqs", "_uids", "_groups")

    def __init__(self, chunk: Any, info: ChunkInfo, index: str) -> None:
        self.chunk = chunk
        self.base = info.uid << 20
        self.origins = info.origins
        self.index = index
        self.count = chunk.count
        self._columns: Dict[str, Any] = {}
        self._plain: Dict[str, bool] = {}
        self._times: Any = False
        self._seqs: Optional[List[int]] = None
        self._uids: Optional[List[int]] = None
        self._groups: Dict[Tuple[str, ...], Any] = {}

    def grouped(self, fields: Sequence[Any]) -> Optional[Tuple[List[Any], List[int], bool]]:
        """The rows by what they have in some fields: the distinct combinations of
        their leaves (for each, one list of leaves per field, as `column` gives them
        for a row), for every row the number of its combination, and whether every
        leaf is a string. The combinations are numbered as the rows first have them.
        None when the reader cannot say it (`NativeChunk.keys`) or a field is one a
        column answers in its own way: the columns are then read row by row."""
        key = tuple(fields)
        try:
            return self._groups[key]
        except KeyError:
            pass
        found = None
        read = getattr(self.chunk, "keys", None)
        # `_id` is not always kept as it is read (`column`).
        if read is not None and key and "_id" not in key \
                and all([type(name) is str and "\x00" not in name for name in key]):
            answer = read(key)
            if answer is not None:
                keys, numbers = answer
                plain = all([type(leaf) is str for parts in keys for leaves in parts
                             for leaf in leaves])
                found = (keys, numbers, plain)
        self._groups[key] = found
        return found

    def seqs(self) -> Optional[List[int]]:
        """The number of the event in every row, for a chunk whose rows say it
        themselves (`ChunkInfo.origins`); None when it is the row's place in the
        chunk. The numbers of a chunk go up with its rows either way."""
        origins = self.origins
        if origins is None:
            return None
        if self._seqs is None:
            read = getattr(self.chunk, "leaves", None)
            try:
                if read is not None:
                    found = [origins[place[0]] << 20 | number[0]
                             for place, number in zip(read(ROW_ORIGIN), read(ROW_NUMBER))]
                else:
                    found = [origins[row[ROW_ORIGIN]] << 20 | row[ROW_NUMBER]
                             for row in self.chunk.rows()]
            except (IndexError, KeyError, TypeError):
                found = []
            if len(found) != self.count:
                raise EngineError("chunk engine: a chunk of %s does not say which events "
                                  "its rows are" % (self.index,))
            self._seqs = found
        return self._seqs

    def seq(self, ordinal: int) -> int:
        seqs = self.seqs()
        return (self.base | ordinal) if seqs is None else seqs[ordinal]

    def uids(self) -> Optional[List[int]]:
        """For every row the `uid` of the chunk its event was first written in (the
        number of the event without its place in that chunk); None when that is this
        chunk for all of them. One column is read for it, where `seqs` reads two."""
        origins = self.origins
        if origins is None:
            return None
        if self._uids is None:
            read = getattr(self.chunk, "leaves", None)
            if self._seqs is not None or read is None:
                found = [seq >> 20 for seq in self.seqs() or ()]
            else:
                try:
                    found = [origins[place[0]] for place in read(ROW_ORIGIN)]
                except (IndexError, KeyError, TypeError):
                    found = []
            if len(found) != self.count:
                raise EngineError("chunk engine: a chunk of %s does not say which events "
                                  "its rows are" % (self.index,))
            self._uids = found
        return self._uids

    def _numbered(self, rows: List[Dict[str, Any]]) -> List[LazyDoc]:
        """Documents of rows that say themselves which events they are: nothing but
        the rows is read for it."""
        origins, index = self.origins, self.index
        try:
            return [LazyDoc(row, origins[row[ROW_ORIGIN]] << 20 | row[ROW_NUMBER], index)
                    for row in rows]
        except (IndexError, KeyError, TypeError):
            raise EngineError("chunk engine: a chunk of %s does not say which events "
                              "its rows are" % (self.index,))

    def column(self, path: Any) -> Optional[List[List[Any]]]:
        """For every row the leaves of one field, as `flatten` gives them; None when
        the format has no columns or the name is not one a column can answer."""
        try:
            return self._columns[path]
        except KeyError:
            pass
        read = getattr(self.chunk, "leaves", None)
        found = None
        if read is not None and type(path) is str and "\x00" not in path:
            found = read(path)
            if path == "_id":
                # A row that keeps the place of its event and not the `_id`.
                places = read(ID_PLACE)
                if any(places):
                    files = read("_file")
                    found = [[event_id(files[at][0], place[0])] if place else found[at]
                             for at, place in enumerate(places)]
        self._columns[path] = found
        return found

    def plain(self, path: str) -> bool:
        """True when every leaf of the column is a string."""
        known = self._plain.get(path)
        if known is None:
            known = True
            for leaves in self._columns[path]:
                for leaf in leaves:
                    if type(leaf) is not str:
                        known = False
                        break
                if not known:
                    break
            self._plain[path] = known
        return known

    def times(self) -> Optional[List[int]]:
        """The time of every row in nanoseconds; None when the column cannot say."""
        if self._times is False:
            times = self._stamped()
            if times is None:
                # The reader may read the timestamps itself (`NativeChunk.times`).
                read = getattr(self.chunk, "times", None)
                times = read("_time") if read is not None else None
            column = self.column("_time") if times is None else None
            if column is not None:
                times = []
                known = _TIMES
                for leaves in column:
                    if len(leaves) != 1 or type(leaves[0]) is not str:
                        times = None
                        break
                    text = leaves[0]
                    moment = known.get(text)
                    if moment is None:
                        moment = _nanos(text)
                        if moment is None:
                            times = None
                            break
                        if len(known) > 200000:
                            known.clear()
                        known[text] = moment
                    times.append(moment)
            self._times = times
        return self._times

    def _stamped(self) -> Optional[List[int]]:
        """The time of every row from the numbers the column is stored as
        (`Chunk.stamps`), without spelling 8,000 timestamps out and reading them
        again; None when the chunk does not keep `_time` that way. The numbers and
        the nanoseconds differ by a factor and a constant, which the smallest and the
        largest timestamp give; both are read the way every timestamp is."""
        read = getattr(self.chunk, "stamps", None)
        found = read("_time") if read is not None else None
        if found is None:
            return None
        numbers, (low, low_text), (high, high_text) = found
        first, last = _exact_nanos(low_text), _exact_nanos(high_text)
        if first is None or last is None or not -_I64 <= first <= last < _I64:
            return None
        if low == high:
            return [first] * len(numbers)
        scale, rest = divmod(last - first, high - low)
        if rest or scale < 1:
            return None
        return [first + (number - low) * scale for number in numbers]

    def docs(self, rows: Optional[Sequence[int]]) -> List[LazyDoc]:
        """The documents of some rows (None: all of them), in row order."""
        base, index = self.base, self.index
        if self.origins is not None and self._seqs is None:
            if rows is not None and not rows:
                return []
            return self._numbered(self.chunk.rows() if rows is None else self.chunk.rows(rows))
        seqs = self.seqs()
        if rows is None:
            if seqs is not None:
                return [LazyDoc(row, seq, index) for seq, row in zip(seqs, self.chunk.rows())]
            return [LazyDoc(row, base | ordinal, index)
                    for ordinal, row in enumerate(self.chunk.rows())]
        if not rows:
            return []
        if seqs is not None:
            return [LazyDoc(row, seqs[ordinal], index)
                    for ordinal, row in zip(rows, self.chunk.rows(rows))]
        return [LazyDoc(row, base | ordinal, index)
                for ordinal, row in zip(rows, self.chunk.rows(rows))]


def _by_column(view: _View, candidates: Optional[Sequence[int]], memo: _Memo,
               entries: Optional[List[Tuple[Any, ...]]] = None) -> List[int]:
    """The candidate rows that match, found from the columns of the fields the matcher
    reads. Raises `_Need` when the matcher reads one more field and `_Beyond` when
    columns cannot answer it. `entries` has, for each candidate, the entries of `_all`
    that took the query's clauses on `_all` (`_taken`): the whole of `_all` as far as
    the matcher can tell."""
    fields = memo.fields
    if entries is None:
        grouped = view.grouped(fields)
        if grouped is not None:
            return _by_key(view, candidates, memo, grouped)
    columns = []
    plain = True
    for name in fields:
        column = view.column(name)
        if column is None:
            raise _Beyond()
        columns.append(column)
        plain = plain and view.plain(name)
    known, matcher = memo.known, memo.matcher
    rows = range(view.count) if candidates is None else candidates
    out = []
    single = columns[0] if len(columns) == 1 and plain else None
    for at, ordinal in enumerate(rows):
        if single is not None:
            key: Any = tuple(single[ordinal])
        elif plain:
            key = tuple([tuple(column[ordinal]) for column in columns])
        else:
            key = tuple([_typed(column[ordinal]) for column in columns])
        if entries is not None:
            key = (key, entries[at])
        hit = known.get(key)
        if hit is None:
            held = dict([(name, column[ordinal]) for name, column in zip(fields, columns)])
            doc = _Narrow(held)
            if entries is not None:
                doc.all_tokens = [_tokens(entry) for given in entries[at] if given is not None
                                  for entry in given]
            hit = bool(matcher(doc))
            if len(known) >= _MAX_KNOWN:
                known.clear()
            known[key] = hit
        if hit:
            out.append(ordinal)
    return out


def _by_key(view: _View, candidates: Optional[Sequence[int]], memo: _Memo,
            grouped: Tuple[List[Any], List[int], bool]) -> List[int]:
    """What `_by_column` gives, from the combinations of leaves the rows of the chunk
    have in the matcher's fields (`_View.grouped`): the matcher is asked once per
    combination, in the order in which the rows first have them, which is the order
    in which the walk over the rows asks it. An answer is kept under the key that
    walk keeps it under, so the two share what they know. With candidates, only
    the combinations of those rows are asked."""
    keys, numbers, plain = grouped
    fields = memo.fields
    known, matcher = memo.known, memo.matcher
    single = len(fields) == 1 and plain
    hits: List[Optional[bool]] = [None] * len(keys)

    def ask(number: int) -> bool:
        parts = keys[number]
        if single:
            key: Any = tuple(parts[0])
        elif plain:
            key = tuple([tuple(leaves) for leaves in parts])
        else:
            key = tuple([_typed(leaves) for leaves in parts])
        hit = known.get(key)
        if hit is None:
            hit = bool(matcher(_Narrow(dict(zip(fields, parts)))))
            if len(known) >= _MAX_KNOWN:
                known.clear()
            known[key] = hit
        hits[number] = hit
        return hit

    if candidates is None:
        for number in range(len(keys)):
            ask(number)
        return list(compress(range(view.count), map(hits.__getitem__, numbers)))
    out = []
    for ordinal in candidates:
        number = numbers[ordinal]
        hit = hits[number]
        if hit is None:
            hit = ask(number)
        if hit:
            out.append(ordinal)
    return out


def _by_value(view: _View, candidates: Optional[Sequence[int]], memo: _Memo,
              cache: Dict[bytes, List[int]], need: Any = None) -> Optional[List[int]]:
    """The candidate rows that match a query with clauses on `_all`: by column for the
    rows whose clauses on `_all` are settled by single values, row by row for the
    others. None when the chunk or the rest of the query does not allow it.

    For a query that is one clause on `_all` (`_Memo.alone`) the caller has not looked
    for candidates: the values that take the clause name the matching rows, and the
    needles are looked for (`need`) only when some row has to be read."""
    try:
        split = _taken(view, memo.clauses, cache)
    except _Beyond:
        memo.clauses = None              # a clause that reads more than `_all`
        return None
    if split is None:
        return None
    taken, unsure = split
    if memo.alone:
        if not unsure:
            return sorted(taken[0])
        candidates = row_candidates(need, view.chunk, cache, True)
        if candidates is not None and not candidates:
            return []
    every = range(view.count) if candidates is None else candidates
    sure = [row for row in every if row not in unsure] if unsure else every
    entries: List[Tuple[Any, ...]] = []
    if not memo.alone:
        entries = [tuple([took.get(row) for took in taken]) for row in sure]
    while True:
        if memo.alone:
            # The one clause is the query: a row matches when a value took it.
            took = taken[0]
            rows = [row for row in sure if row in took]
            break
        try:
            rows = _by_column(view, sure, memo, entries)
            break
        except _Need as need_more:
            name = need_more.name
            if type(name) is not str or name in memo.fields or len(memo.fields) >= _MAX_FIELDS:
                memo.off = True
                return None
            memo.fields.append(name)
            memo.known.clear()
        except _Beyond:
            memo.off = True
            return None
    if unsure:
        rest = [row for row in every if row in unsure]
        matcher = memo.matcher
        rows = sorted(rows + [ordinal for ordinal, doc in zip(rest, view.docs(rest))
                              if matcher(doc)])
    return rows


def _crowded(view: _View, memo: _Memo) -> bool:
    """Does the chunk have more combinations of leaves in the matcher's fields than
    are worth asking one by one (`_CROWDED`)? Only where the reader counts them
    (`_View.grouped`), which the matcher is then asked through anyway."""
    if not memo.fields:
        return False
    grouped = view.grouped(memo.fields)
    return grouped is not None and len(grouped[0]) > _CROWDED


def _match(view: _View, need: Any, memo: _Memo) -> Tuple[List[int], Optional[List[LazyDoc]]]:
    """The rows of one chunk that match, and their documents when they had to be built
    to find that out."""
    if memo.exact_id is not None:
        column = view.column("_id")
        if column is not None:
            # column() restores derived IDs as well as explicitly stored ones.
            # Keep duplicates: exact totals and pagination still need them.
            return [i for i, values in enumerate(column) if memo.exact_id in values], None
    cache: Dict[bytes, List[int]] = {}
    if memo.clauses is not None and not memo.off and \
            getattr(view.chunk, "holders", None) is not None:
        # The values answer for most rows, so a wider choice of rows costs little.
        candidates = None
        if not memo.alone:
            candidates = row_candidates(need, view.chunk, cache, True)
            if candidates is not None and not candidates:
                return [], None
        found = _by_value(view, candidates, memo, cache, need)
        if found is not None:
            return found, None
    if memo.wide and not memo.off and memo.clauses is None \
            and getattr(view.chunk, "leaves", None) is not None:
        # A matcher that reads fields only is asked of every row by column, without
        # looking for the needles first: that reads every column of the chunk, and
        # the matcher needs those of its fields alone.
        fields = list(memo.fields)
        while True:
            try:
                if _crowded(view, memo) \
                        and row_candidates(need, view.chunk, cache) is not None:
                    # Nearly every row has leaves of its own in these fields (a
                    # search for one event by its request ID) and the needles leave
                    # rows out: those rows are asked below, in this chunk.
                    break
                return _by_column(view, None, memo), None
            except _Need as need_more:
                name = need_more.name
                if type(name) is str and name not in memo.fields \
                        and len(memo.fields) < _MAX_FIELDS:
                    memo.fields.append(name)
                    memo.known.clear()
                    continue
            except _Beyond:
                pass
            # Some row asked for more than columns give: from here on only the rows
            # the needles leave are asked, as if this had not been tried.
            memo.wide = False
            memo.fields[:] = fields
            memo.known.clear()
            break
    candidates = row_candidates(need, view.chunk, cache)
    if candidates is not None and not candidates:
        return [], None
    while not memo.off and memo.clauses is None:
        try:
            return _by_column(view, candidates, memo), None
        except _Need as need_more:
            name = need_more.name
            if type(name) is not str or name in memo.fields or len(memo.fields) >= _MAX_FIELDS:
                memo.off = True
            else:
                memo.fields.append(name)
                memo.known.clear()
        except _Beyond:
            # Not kept for the next chunk when only this chunk has no columns.
            if getattr(view.chunk, "leaves", None) is None:
                break
            memo.off = True
    matcher = memo.matcher
    rows: List[int] = []
    kept: List[LazyDoc] = []
    ordinals = range(view.count) if candidates is None else candidates
    for ordinal, doc in zip(ordinals, view.docs(candidates)):
        if matcher(doc):
            rows.append(ordinal)
            kept.append(doc)
    return rows, kept


def _page_keys(view: _View, rows: Sequence[int], plan: SearchPlan, size: int,
               descending: bool, after_ms: Optional[int],
               docs: Optional[List[LazyDoc]] = None
               ) -> Optional[Tuple[List[int], List[Tuple[int, int]]]]:
    """Of the matching rows of a chunk, those that can be among the first `size`
    documents of the page, as `(tied, pairs)`: the rows at the very millisecond the
    page starts after (`page_of` tells those apart), and `(milliseconds, row)` for the
    best `size` of the others, with every row that ties with the last of them. With
    no order asked for, the last `size` rows, with the number of their event in the
    place of the time. None when the times of the rows cannot be read from a column
    and `docs` (the documents of `rows`) were not given."""
    if plan.keys is None:
        return [], [(view.seq(ordinal), ordinal) for ordinal in rows[-size:]]
    times = view.times()
    if times is not None:
        pairs = [(times[ordinal] // 1000000, ordinal) for ordinal in rows]
    elif docs is not None:
        pairs = [(doc.time_ns // 1000000, ordinal) for ordinal, doc in zip(rows, docs)]
    else:
        return None
    tied: List[int] = []
    if after_ms is not None:
        tied = [ordinal for millis, ordinal in pairs if millis == after_ms]
        pairs = [pair for pair in pairs
                 if (pair[0] < after_ms if descending else pair[0] > after_ms)]
    return tied, _best(pairs, size, descending)


def _best(pairs: List[Any], size: int, descending: bool) -> List[Any]:
    """The `size` best of some `(milliseconds, ...)` tuples and all that tie with the
    last of them, in the order given."""
    if len(pairs) <= size:
        return pairs
    if descending:
        cut = heapq.nlargest(size, [pair[0] for pair in pairs])[-1]
        return [pair for pair in pairs if pair[0] >= cut]
    cut = heapq.nsmallest(size, [pair[0] for pair in pairs])[-1]
    return [pair for pair in pairs if pair[0] <= cut]


def _page_rows(view: _View, rows: Sequence[int], plan: SearchPlan, size: int,
               descending: bool, after_ms: Optional[int],
               bound: Optional[int] = None) -> Sequence[int]:
    """The rows `_page_keys` names, in row order: the rest need not be built. `bound`
    is the millisecond of the last document of a page in time order that is full: a
    row beyond it cannot enter the page, and is left out as well."""
    if len(rows) <= size and (plan.keys is None or (after_ms is None and bound is None)):
        return rows
    found = _page_keys(view, rows, plan, size, descending, after_ms)
    if found is None:
        return rows
    tied, pairs = found
    if bound is not None and plan.keys is not None:
        pairs = [pair for pair in pairs
                 if (pair[0] >= bound if descending else pair[0] <= bound)]
    return sorted(tied + [ordinal for _, ordinal in pairs])


class _Thin(object):
    """Builds the documents the aggregations run over.

    With `weigh` it keeps, for the events of each chunk, the distinct documents and
    how many events each stands for, and not one entry per event: what
    `weighted.aggregate` reads, and all a search over many events has to hold or to
    send. `docs` cannot be given then."""

    def __init__(self, body_aggs: Any, weigh: bool = False) -> None:
        fields = agg_fields(body_aggs)
        #: The fields whose leaves the aggregations read.
        self.dynamic = [name for name in fields if _kind(name) != "datetime"]
        self.ingest = "_ingest_time" in fields
        #: `_time` is read exactly (a `min`, a `max`), or only by date histograms.
        self.exact_time = False
        self._widths: set = set()
        self._uses(body_aggs)
        #: Above 0: `_time` is only read by date histograms of this one width, so a
        #: document keeps the start of its bucket and not its own time.
        self.width_ms = 0
        if not self.exact_time and len(self._widths) == 1:
            self.width_ms = next(iter(self._widths))
        elif self._widths:
            self.exact_time = True
        #: The distinct documents, the key of each, and for every event that was added
        #: the position of its document: small enough to cross a process boundary.
        self.things: List[ThinDoc] = []
        self.keys: List[Any] = []
        self.codes: List[int] = []
        self._known: Dict[Any, int] = {}
        self._budgeted = searchlimits.active()
        self._charged = 0
        #: With `weigh`, once `settle` ran: `codes` has every document once for each
        #: stretch of `marks`, in the order its first event came in, and `weights`
        #: has beside each the number of events of that stretch it stands for.
        self.weigh = weigh
        self.weights: List[int] = []
        self._settled = 0           # the codes before this one are weighed
        self._settled_marks = 0     # the marks before this one are of weighed codes
        #: Where in `codes` the events of each chunk they were first written in begin,
        #: as `((place of the index, uid of that chunk), position)`: what puts the
        #: events back in the order they came in, whatever order the chunks were read.
        self.marks: List[Tuple[Any, int]] = []
        #: The place of the index the events added next are in.
        self.position = 0
        self._origin: Any = None

    @property
    def docs(self) -> List[ThinDoc]:
        """One document per event that was added, in the order the events came into
        their index, the indexes in the order they were named: a sum of fractions and
        the spelling of a bucket's key depend on that order in their last digit."""
        if self.weigh:
            raise ValueError("the events were weighed: they cannot be given one by one")
        things = self.things
        return [things[code] for code in self._ordered(self.codes)]

    def _ordered(self, values: List[int]) -> List[int]:
        """`values` (`codes`, or the `weights` beside them) in the order the events
        came into their index."""
        marks = self.marks
        for at in range(len(marks) - 1):
            if marks[at][0] > marks[at + 1][0]:
                ends = [start for _, start in marks[1:]] + [len(values)]
                ordered: List[int] = []
                for (_, start), end in sorted(zip(marks, ends), key=lambda item: item[0][0]):
                    ordered.extend(values[start:end])
                return ordered
        return values

    def _charge_arrays(self, codes: int = 0, marks: int = 0) -> None:
        # Retained list slots, ordered copies and, for weighted runs, counts.
        # Account for growth only, even when settle() runs several times.
        size = (len(self.codes) + codes) * (48 if self.weigh else 24)
        size += (len(self.marks) + marks) * 160
        if size > self._charged:
            searchlimits.charge(size - self._charged)
            self._charged = size

    def settle(self) -> None:
        """With `weigh`: turn the events added since the last call into their distinct
        documents and the number of events of each. Called when a chunk was added, so
        that no more than the events of one chunk are ever held one by one."""
        codes, marks = self.codes, self.marks
        start = self._settled
        if not self.weigh or start == len(codes):
            if self._budgeted:
                self._charge_arrays()
            return
        first = self._settled_marks
        edges = [mark[1] for mark in marks[first:]]
        edges.append(len(codes))
        fresh: List[int] = []
        weights = self.weights
        begin = start
        for number, end in enumerate(edges):
            if end > begin:
                # A `Counter` keeps its keys in the order they were first met. The
                # events before the first new mark go on with the stretch before them:
                # a document that is there already is then twice in `codes`, which
                # `aggregated` adds up.
                counts = Counter(codes[begin:end])
                fresh.extend(counts)
                weights.extend(counts.values())
            if number < len(edges) - 1:
                marks[first + number] = (marks[first + number][0], start + len(fresh))
            begin = end
        codes[start:] = fresh
        self._settled = len(codes)
        self._settled_marks = len(marks)
        if self._budgeted:
            self._charge_arrays()

    def aggregated(self, spec: Any) -> Optional[Dict[str, Any]]:
        """The aggregations of `spec` over the events that were added, worked out from
        the distinct documents and how many events each stands for (`weighted.py`).
        None when that would not be what one document per event gives, to the last
        digit: `docs` is then what the aggregations are run over."""
        runs = compile_aggs(spec)
        if runs is None:
            return None
        things = self.things
        if self.weigh:
            self.settle()
            weighed: Dict[int, int] = {}
            for code, weight in zip(self._ordered(self.codes), self._ordered(self.weights)):
                weighed[code] = weighed.get(code, 0) + weight
            return aggregate(runs, [(things[code], weight) for code, weight in weighed.items()])
        codes = self._ordered(self.codes)
        counts = Counter(codes)
        # The documents in the order their first events came in, as `docs` has them.
        return aggregate(runs, [(things[code], counts[code]) for code in dict.fromkeys(codes)])

    def _mark(self, uid: int) -> None:
        key = (self.position, uid)
        if key != self._origin:
            self._origin = key
            self.marks.append((key, len(self.codes)))

    def _new(self, key: Any) -> int:
        """A document for a key not met before: `(time, ingest time, leaves per field,
        ...)`."""
        if self._budgeted:
            # The mapping, ThinDoc, tuple and its fields are materialized once
            # per distinct document. A document is not necessarily an output
            # bucket. The aggregation itself accounts for its bucket limit.
            if len(self.keys) % 1024 == 0:
                searchguard.check()
            size = 512 + 128 * len(key[2])
            for values in key[2]:
                for value in values:
                    size += 64 + (4 * len(value) if isinstance(value, str) else 0)
            searchlimits.charge(size)
        leaves = dict([(name, list(values)) for name, values in zip(self.dynamic, key[2])
                       if values])
        code = self._known[key] = len(self.things)
        self.things.append(ThinDoc(leaves, key[0], key[1]))
        self.keys.append(key)
        return code

    def export(self) -> Tuple[Any, ...]:
        """What was added, for `absorb` in another process: the keys, the codes, the
        marks and, with `weigh`, the weights."""
        self.settle()
        out: Tuple[Any, ...] = (self.keys, array("I", self.codes).tobytes(),
                                [(key[1], start) for key, start in self.marks])
        if self.weigh:
            out += (array("I", self.weights).tobytes(),)
        return out

    def absorb(self, keys: List[Any], codes: bytes, marks: List[Tuple[int, int]],
               position: int, weights: Optional[bytes] = None) -> None:
        """Add what a `_Thin` in another process collected from one chunk of the index
        at `position`. With `weigh`, what comes without `weights` (a node that runs
        older code) is weighed here."""
        if weights is not None and not self.weigh:
            raise ValueError("weighed events came to a search that reads them one by one")
        self.settle()
        known = self._known
        local = []
        for key in keys:
            code = known.get(key)
            local.append(self._new(key) if code is None else code)
        given = array("I")
        if self._budgeted:
            self._charge_arrays(len(codes) // given.itemsize, len(marks))
        given.frombytes(codes)
        base = len(self.codes)
        self.codes.extend([local[code] for code in given])
        self.marks.extend([((position, uid), base + start) for uid, start in marks])
        self._origin = None
        if weights is not None:
            counted = array("I")
            counted.frombytes(weights)
            if len(counted) != len(given):
                raise ValueError("the weights of a chunk do not go with its documents")
            self.weights.extend(counted)
            self._settled = len(self.codes)
            self._settled_marks = len(self.marks)
        else:
            self.settle()

    def _uses(self, spec: Any) -> None:
        if not isinstance(spec, dict):
            return
        for body in spec.values():
            if not isinstance(body, dict):
                continue
            for key, inner in body.items():
                if key in ("aggs", "aggregations"):
                    self._uses(inner)
                elif isinstance(inner, dict) and inner.get("field") == "_time":
                    match = _INTERVAL.match(str(inner.get("fixed_interval", "")))
                    if key == "date_histogram" and match:
                        self._widths.add(int(match.group(1)) * _INTERVAL_MS[match.group(2)])
                    else:
                        self.exact_time = True

    def _coarse(self, moment: Optional[int]) -> Optional[int]:
        """The start of the bucket of a time: the histogram puts it in the same one."""
        if moment is None or not self.width_ms:
            return moment
        millis = moment // 1000000
        return (millis - millis % self.width_ms) * 1000000

    def _take(self, moment: Optional[int], ingest: Optional[int],
              parts: Tuple[Tuple[Any, ...], ...], plain: bool) -> None:
        key: Any = (moment, ingest, parts)
        if not plain:
            key = key + (tuple([type(value) for values in parts for value in values]),
                         tuple([repr(value) for values in parts for value in values
                                if type(value) is float]))
        code = self._known.get(key)
        self.codes.append(self._new(key) if code is None else code)

    def add(self, doc: LazyDoc) -> None:
        self._mark(doc.seq >> 20)
        moment: Optional[int] = None
        if self.exact_time or self.width_ms:
            moment = self._coarse(doc.time_ns)
        ingest = doc.ingest_ns if self.ingest else None
        source = doc.source
        plain = True
        parts = []
        for name in self.dynamic:
            values = leaves_at(source, name)
            for value in values:
                if type(value) is not str:
                    plain = False
            parts.append(tuple(values))
        self._take(moment, ingest, tuple(parts), plain)

    def add_rows(self, view: _View, rows: Optional[Sequence[int]]) -> bool:
        """Add some rows of a chunk (None: all of them) from its columns. False when
        the columns cannot give what the aggregations read: nothing was added."""
        if self.ingest:
            return False
        if view.origins is None and self.dynamic and not (self.exact_time or self.width_ms):
            grouped = view.grouped(self.dynamic)
            if grouped is not None:
                self._add_keys(view, rows, grouped)
                return True
        columns = []
        plain = True
        for name in self.dynamic:
            column = view.column(name)
            if column is None:
                return False
            columns.append(column)
            plain = plain and view.plain(name)
        times = None
        if self.exact_time or self.width_ms:
            times = view.times()
            if times is None:
                return False
        width = self.width_ms
        known, codes = self._known, self.codes
        uids = view.uids()
        origin = -1
        if uids is None:
            self._mark(view.base >> 20)
            if rows is None and times is None and len(columns) == 1 and plain:
                # Single-field groups over a complete chunk need neither a
                # per-row column loop nor an intermediate list of keys.
                for values in columns[0]:
                    key = (None, None, (tuple(values),))
                    code = known.get(key)
                    codes.append(self._new(key) if code is None else code)
                return True
        for ordinal in (range(view.count) if rows is None else rows):
            if uids is not None and uids[ordinal] != origin:
                origin = uids[ordinal]
                self._mark(origin)
            moment = None
            if times is not None:
                moment = times[ordinal]
                if width:
                    millis = moment // 1000000
                    moment = (millis - millis % width) * 1000000
            parts = tuple([tuple(column[ordinal]) for column in columns])
            if plain:
                key = (moment, None, parts)
                code = known.get(key)
                codes.append(self._new(key) if code is None else code)
            else:
                self._take(moment, None, parts, False)
        return True


    def _add_keys(self, view: _View, rows: Optional[Sequence[int]],
                  grouped: Tuple[List[Any], List[int], bool]) -> None:
        """What `add_rows` adds for a chunk whose rows are its own events and whose
        time is not read, from the combinations of leaves its rows have in the
        fields the aggregations read (`_View.grouped`): one document per combination,
        numbered as the rows that are added first have them."""
        keys, numbers, plain = grouped
        self._mark(view.base >> 20)
        known, codes = self._known, self.codes
        local: List[Optional[int]] = [None] * len(keys)

        def code_of(number: int) -> int:
            parts = tuple([tuple(leaves) for leaves in keys[number]])
            key: Any = (None, None, parts)
            if not plain:
                # As `_take` tells documents apart.
                key = key + (tuple([type(value) for values in parts for value in values]),
                             tuple([repr(value) for values in parts for value in values
                                    if type(value) is float]))
            code = known.get(key)
            if code is None:
                code = self._new(key)
            local[number] = code
            return code

        if rows is None:
            for number in range(len(keys)):
                code_of(number)
            codes.extend(map(local.__getitem__, numbers))
            return
        for ordinal in rows:
            code = local[numbers[ordinal]]
            codes.append(code_of(numbers[ordinal]) if code is None else code)


class Job(object):
    """One search as a worker process sees it: the plan compiled again from the body,
    and what `run` derives from it."""

    def __init__(self, plan: SearchPlan, body: Dict[str, Any],
                 decode: Callable[[Any], Any],
                 token_hash: Optional[Callable[[str], int]] = None) -> None:
        self.plan = plan
        self.decode = decode
        self.need = need_of(plan.query)
        self.spec = body.get("aggs", body.get("aggregations", {})) if plan.aggs else None
        keys = plan.keys
        self.descending = keys is None or keys[0][1] == "desc"
        self.after_ms: Optional[int] = plan.after[0] if plan.after is not None else None
        self.memos = _Memos(plan, token_hash)


#: What `scan_chunk` returns: the number of matching rows, the aggregation documents
#: (`_Thin.export`: keys, codes, marks and, when they were weighed, weights) or None,
#: and the page keys (`_page_keys`) or None.
Scanned = Tuple[int, Optional[Tuple[Any, ...]],
                Optional[Tuple[List[int], List[Tuple[int, int]]]]]


def scan_chunk(job: Job, segment: Segment, ordinal: int, index: str, inside: bool,
               within: bool, paged: bool, weigh: bool = False) -> Scanned:
    """Everything a search needs of one chunk except its rows: the count of matches,
    what the aggregations read of them, and which rows can be on the page. With
    `weigh` the aggregation documents come with the number of events each stands for,
    and not once per event (`_Thin`)."""
    info = segment.chunks[ordinal]
    view = _View(job.decode(segment.chunk_bytes(ordinal)), info, index)
    rows: Optional[List[int]] = None
    docs: Optional[List[LazyDoc]] = None
    count = view.count
    if not inside:
        rows, docs = job.memos.match(view, job.need, segment, ordinal, within)
        count = len(rows)
    collected = None
    if job.spec is not None and count:
        thin = _Thin(job.spec, weigh)
        if not thin.add_rows(view, rows):
            if docs is None:
                docs = view.docs(rows)
            for doc in docs:
                thin.add(doc)
        collected = thin.export()
    keys = None
    if paged and count:
        every = range(view.count) if rows is None else rows
        keys = _page_keys(view, every, job.plan, job.plan.size, job.descending,
                          job.after_ms, docs)
        if keys is None:
            keys = _page_keys(view, every, job.plan, job.plan.size, job.descending,
                              job.after_ms, view.docs(rows))
    return count, collected, keys


#: What an exact search does with one chunk it has to read: its place in the list of
#: targets, and the `inside`, `within` and `paged` of `scan_chunk`.
_Read = Tuple[int, bool, bool, bool]


def _reads(plan: SearchPlan, found: List[Target], whole: bool, low: Optional[int],
           high: Optional[int], thin: Optional["_Thin"]) -> Tuple[int, List[_Read]]:
    """Which chunks a search that needs the exact total (or aggregates) has to read,
    and the rows of the chunks it counts from their footers instead."""
    size = plan.size
    timed = plan.keys is not None
    descending = not timed or plan.keys[0][1] == "desc"
    after_ms: Optional[int] = plan.after[0] if plan.after is not None else None
    counted = 0
    reads: List[_Read] = []
    spans: List[Tuple[int, int, int]] = []   # (edge, rows, place) of chunks that match whole
    for place, (_, segment, ordinal, _) in enumerate(found):
        info = segment.chunks[ordinal]
        within = (low is None or info.min_ns >= low) and (high is None or info.max_ns < high)
        inside = whole and within
        paged = size > 0
        newest, oldest = info.max_ns // 1000000, info.min_ns // 1000000
        if paged and timed and after_ms is not None:
            if (oldest > after_ms) if descending else (newest < after_ms):
                paged = False
        if paged and timed and inside and info.rows and (
                after_ms is None or ((newest < after_ms) if descending else (oldest > after_ms))):
            # Every event of the chunk matches and lies beyond where the page starts.
            spans.append((oldest if descending else -newest, info.rows, place))
        if inside and thin is None and not paged:
            counted += info.rows         # counted from the footer
            continue
        reads.append((place, inside, within, paged))
    if spans and sum(rows for _, rows, _ in spans) >= size:
        # The page is filled by the chunks whose events are newest (oldest, for a page
        # in rising order): a chunk whose every event comes after the last event those
        # chunks are sure to give cannot put an event on the page, so only its rows
        # are counted. A page of the newest events then reads a chunk or two, not all.
        spans.sort(reverse=True)
        sure = 0
        for edge, rows, _ in spans:
            sure += rows
            if sure >= size:
                break
        kept: List[_Read] = []
        for place, inside, within, paged in reads:
            info = found[place][1].chunks[found[place][2]]
            reach = info.max_ns // 1000000 if descending else -(info.min_ns // 1000000)
            if paged and reach < edge:
                if inside and thin is None:
                    counted += info.rows
                    continue
                paged = False
            kept.append((place, inside, within, paged))
        reads = kept
    return counted, reads


def _scan_page(plan: SearchPlan, body: Dict[str, Any], found: List[Target], fan: Any,
               items: List[Any], places: List[int],
               weigh: bool = False) -> Optional[List[Scanned]]:
    """Count every match, but only ask for page keys where they can still win.

    A filtered query cannot know its page boundary from the footers alone. For a
    large exact search, scan a parallel first batch in time order. Its worst
    qualifying timestamp bounds the final page even if later chunks overlap it.
    Keep ties: the second sort key can bring a row from a later chunk onto the page.
    """
    if not (plan.keys and plan.size and plan.counted and plan.after is None
            and not plan.aggs and len(items) >= 32):
        return fan.scan(body, items, weigh) if weigh else fan.scan(body, items)
    first = max(1, fan.workers) * _BATCH_PER_WORKER
    if len(items) < 4 * first or not all(item[-1] for item in items):
        return fan.scan(body, items)
    leading = fan.scan(body, items[:first])
    if leading is None:
        return None
    descending = plan.keys[0][1] == "desc"
    choose = heapq.nlargest if descending else heapq.nsmallest
    times = choose(plan.size, (ms for _, _, keys in leading if keys is not None
                               for ms, _ in keys[1]))
    rest = items[first:]
    if len(times) == plan.size:
        cutoff = times[-1]
        for pos, place in enumerate(places[first:]):
            _, segment, ordinal, _ = found[place]
            info = segment.chunks[ordinal]
            outside = (info.max_ns // 1000000 < cutoff if descending
                       else info.min_ns // 1000000 > cutoff)
            if outside:
                rest[pos] = (*rest[pos][:-1], False)
    remaining = fan.scan(body, rest)
    # A failed second batch must fall back to the whole original search. No
    # partial counts or aggregations have been applied by the caller yet.
    return None if remaining is None else leading + remaining


def _fanned(plan: SearchPlan, body: Dict[str, Any], found: List[Target], fan: Any,
            decode: Callable[[Any], Any], thin: Optional["_Thin"],
            counted: int, reads: List[_Read],
            bound: Optional[int] = None) -> Optional[Tuple[int, List[LazyDoc]]]:
    """The total and the page of a search that has to look at every chunk, with the
    chunks read by the worker processes of `fan`. `counted` and `reads` are what
    `_reads` said. `bound` is the millisecond of the last document of a page in time
    order that is already full: no document beyond it is read. None when that is not
    worth it, or the workers could not be used: the caller then reads the chunks
    itself."""
    size = plan.size
    timed = plan.keys is not None
    descending = not timed or plan.keys[0][1] == "desc"
    total = counted
    items = []           # what the workers read
    places = []          # for each item, its place in `found`
    heavy = 0
    for place, inside, within, paged in reads:
        index, segment, ordinal, _ = found[place]
        items.append((segment.locator, ordinal, index, inside, within, paged))
        places.append(place)
        heavy += segment.chunks[ordinal].rows
    if not fan.worth(len(items), heavy):
        return None
    try:
        results = _scan_page(plan, dict(body, query=plan.query), found, fan, items, places,
                             thin is not None and thin.weigh)
    except Vanished:
        # A worker opens a segment file by its path, and a merge removed one after the
        # folder was listed. This process has those files open, so it reads the chunks
        # itself. An object that is gone from a bucket is gone for this process too.
        if any(found[place][1].remote is not None for place in places):
            raise
        return None
    if results is None:
        return None
    tied: List[Tuple[int, int]] = []            # (place, row)
    best: List[Tuple[int, int, int]] = []       # (milliseconds or seq, place, row)
    full = False
    for place, (count, collected, keys) in zip(places, results):
        searchguard.check()
        total += count
        if collected is not None and thin is not None:
            thin.absorb(collected[0], collected[1], collected[2], found[place][3],
                        collected[3] if len(collected) > 3 else None)
        if keys is None:
            continue
        if timed:
            tied.extend([(place, row) for row in keys[0]])
            best.extend([(millis, place, row) for millis, row in keys[1]])
            if len(best) > 4 * size + 1024:
                best = _best(best, size, descending)
        elif not full:
            # No order asked for: the chunks fill the page in the order `run` reads
            # them, by the numbers of their events.
            best.extend([(seq, place, row) for seq, row in keys[1]])
            best.sort(reverse=True)
            del best[size:]
            full = len(best) >= size
    if timed:
        best = _best(best, size, descending)
        if bound is not None:
            best = [item for item in best
                    if (item[0] >= bound if descending else item[0] <= bound)]
    wanted: Dict[int, List[int]] = {}
    for place, row in tied + [(place, row) for _, place, row in best]:
        wanted.setdefault(place, []).append(row)
    order = sorted(wanted)
    page: List[LazyDoc] = []
    read = None
    if len(order) >= fan.min_chunks:
        # The rows of the page are in many chunks (events that did not arrive in the
        # order of their times): the workers read those as well.
        try:
            read = fan.page([(found[place][1].locator, found[place][2], found[place][0],
                              sorted(set(wanted[place]))) for place in order])
        except Vanished:
            if any(found[place][1].remote is not None for place in order):
                raise
            read = None     # as above: the rows are read here
    if read is not None:
        for place, pairs in zip(order, read):
            index = found[place][0]
            page.extend([LazyDoc(row, seq, index) for row, seq in pairs])
        return total, page
    for place in order:
        index, segment, ordinal, _ = found[place]
        page.extend([LazyDoc(row, seq, index) for row, seq in
                     page_rows(segment, ordinal, index, sorted(set(wanted[place])), decode)])
    return total, page


def _batch(plan: SearchPlan, body: Dict[str, Any], found: List[Target], start: int,
           fan: Any, decode: Callable[[Any], Any], whole: bool, low: Optional[int],
           high: Optional[int], bound: Optional[int], distant: bool
           ) -> Optional[Tuple[int, List[LazyDoc], int, bool]]:
    """The next chunks of a page in time order that does not need an exact total, read
    by the worker processes of `fan`: from target `start` on, the chunks that can still
    put a document on the page, up to `_BATCH_PER_WORKER` for each worker. `bound` is
    the millisecond of the last document of a page that is full, None before that.

    Gives the matches in those chunks, the documents of them that can be on the page,
    the first target that was not looked at, and whether a chunk was passed over
    unread. None when so little is left that the workers are not asked, or when they
    cannot be used: the caller reads the chunks one by one."""
    descending = plan.keys[0][1] == "desc"
    after_ms: Optional[int] = plan.after[0] if plan.after is not None else None
    most = max(fan.min_chunks, _BATCH_PER_WORKER * fan.workers)
    reads: List[_Read] = []
    passed_over = False
    place = start
    while place < len(found) and len(reads) < most:
        info = found[place][1].chunks[found[place][2]]
        newest, oldest = info.max_ns // 1000000, info.min_ns // 1000000
        if bound is not None and ((newest < bound) if descending else (oldest > bound)):
            break       # neither this chunk nor a later one can put a row on the page
        if after_ms is not None and \
                ((oldest > after_ms) if descending else (newest < after_ms)):
            passed_over = True      # every row is before the place the page starts
        else:
            within = (low is None or info.min_ns >= low) and \
                (high is None or info.max_ns < high)
            reads.append((place, whole and within, within, True))
        place += 1
    if not fan.worth(len(reads), sum(found[at][1].chunks[found[at][2]].rows
                                     for at, _, _, _ in reads)):
        return None
    if distant and not _elsewhere(fan):
        warm((found[at][1], found[at][2]) for at, _, _, _ in reads)
    fanned = _fanned(plan, body, found, fan, decode, None, 0, reads, bound)
    if fanned is None:
        return None
    return fanned[0], fanned[1], place, passed_over


def _elsewhere(fan: Any) -> bool:
    """Whether `fan` has the chunks read on other machines (search nodes): they are
    then not fetched to this one first."""
    return fan is not None and bool(getattr(fan, "remote", False))


class _Ahead(object):
    """Reading ahead for a search that stops when its page is full: the chunks of a
    bucket are fetched a few at a time, 1, then 2, 4, 8 and 16 more, so that a page the
    first chunk fills costs one request and a long walk does not wait for each chunk
    by itself."""

    def __init__(self, found: List[Target]) -> None:
        self.found = found
        self.until = 0          # the targets before this one were fetched or passed
        self.step = 1

    def reach(self, place: int) -> None:
        if place < self.until:
            return
        step, self.step = self.step, min(self.step * 2, 16)
        self.until = place + step
        if step > 1:
            warm((target[1], target[2]) for target in self.found[place:place + step])


def page_rows(segment: Segment, ordinal: int, index: str, rows: Sequence[int],
              decode: Callable[[Any], Any]) -> List[Tuple[Dict[str, Any], int]]:
    """Some rows of one chunk as `(row, number of the event)`, in row order: what a
    document of the page is made of, small enough to cross a process boundary."""
    view = _View(decode(segment.chunk_bytes(ordinal)), segment.chunks[ordinal], index)
    return [(doc.row, doc.seq) for doc in view.docs(rows)]


#: The aggregations a search could not answer from the number of events of each
#: document (a fraction turned up in a sum), by the indexes they were asked of: asked
#: again, their events are read one by one at once, and not weighed first for nothing.
_ONE_BY_ONE: "OrderedDict[str, None]" = OrderedDict()
_ONE_BY_ONE_KEPT = 256
_ONE_BY_ONE_LOCK = threading.Lock()


def _asked(spec: Any, sources: Sequence[Source]) -> Optional[str]:
    """A name for some aggregations over some indexes, for `_ONE_BY_ONE`."""
    try:
        return json.dumps([sorted(set([str(source[0]) for source in sources])), spec],
                          sort_keys=True)
    except (TypeError, ValueError):
        return None


def run(plan: SearchPlan, body: Dict[str, Any], sources: Sequence[Source],
        decode: Callable[[Any], Any], token_hash: Callable[[str], int],
        fan: Any = None) -> Dict[str, Any]:
    """The answer to one planned search over `sources`. `fan` (`fanout.Fan`) reads the
    chunks of a search that must look at all of them in worker processes.

    Aggregations that the number of events of each distinct document can answer
    (`weighted.compile_aggs`) are collected that way, a few numbers for a chunk and
    not one for each of its events. When a value then turns up that the counts cannot
    answer for, the search is run once more with its events one by one."""
    searchguard.check()
    started = time.time()
    spec = body.get("aggs", body.get("aggregations", {})) if plan.aggs else None
    weigh = spec is not None and compile_aggs(spec) is not None
    name = _asked(spec, sources) if weigh else None
    declined = False
    if name is not None:
        with _ONE_BY_ONE_LOCK:
            if name in _ONE_BY_ONE:
                _ONE_BY_ONE.move_to_end(name)
                weigh, declined = False, True
    answer = _run(plan, body, sources, decode, token_hash, fan, started, weigh, declined)
    if answer is None:
        if name is not None:
            with _ONE_BY_ONE_LOCK:
                _ONE_BY_ONE[name] = None
                while len(_ONE_BY_ONE) > _ONE_BY_ONE_KEPT:
                    _ONE_BY_ONE.popitem(last=False)
        answer = _run(plan, body, sources, decode, token_hash, fan, started, False, True)
    if answer is None:
        raise EngineError("a search that reads its events one by one gave no answer")
    searchguard.check()
    return answer


def _run(plan: SearchPlan, body: Dict[str, Any], sources: Sequence[Source],
         decode: Callable[[Any], Any], token_hash: Callable[[str], int],
         fan: Any, started: float, weigh: bool, declined: bool) -> Optional[Dict[str, Any]]:
    """`run`. `weigh`: the aggregation documents are weighed; the answer is then None
    when the counts cannot give it. `declined`: the counts are known not to give it,
    and are not asked."""
    if plan.size == 0 and not plan.aggs and plan.query == {"match_all": {}}:
        # These are the live segments in this request's verified view. Each
        # segment already summed the decoded footer counts when it was opened.
        # Counting needs neither a sorted list of chunks nor a reader RPC.
        total = 0
        for _, segments in sources:
            for segment in segments:
                searchguard.check()
                total += segment.rows
        response = respond(plan, [], total=total, page=[])
        response["took"] = max(1, int((time.time() - started) * 1000))
        return response
    need = need_of(plan.query)
    low, high = time_bounds(plan.query)
    found = targets(sources, need, low, high, token_hash)
    whole = only_time(plan.query)
    keys = plan.keys
    timed = keys is not None
    descending = not timed or keys[0][1] == "desc"
    if descending:
        found.sort(key=lambda target: -target[1].chunks[target[2]].max_ns)
    else:
        found.sort(key=lambda target: target[1].chunks[target[2]].min_ns)
    thin = _Thin(body.get("aggs", body.get("aggregations", {})), weigh) if plan.aggs else None
    size = plan.size
    # The number of matches must be exact when the body asks for it, and when no hits
    # are asked for (a count is then all the answer there is).
    exact = plan.counted is True or size == 0
    after_ms: Optional[int] = plan.after[0] if plan.after is not None else None
    memos = _Memos(plan, token_hash)
    if memos.long:
        # In a bucket: what `memos` asks the token indexes, fetched side by side.
        warm_token_indexes([segment for segment in dict.fromkeys([target[1] for target in found])
                            if segment.remote is not None],
                           [token_hash(LONG_KEY + name) for name in memos.long])
    page: List[LazyDoc] = []
    full = False             # the page holds `size` documents
    total = 0
    lower_bound = False      # some chunk was left unread, so `total` is a lower bound
    # Chunks in a bucket are fetched before they are read, several at a time.
    distant = any(segment.remote is not None for _, segments in sources
                  for segment in segments)
    ahead: Optional[_Ahead] = None
    if exact or thin is not None:
        if fan is not None or distant:
            counted, reads = _reads(plan, found, whole, low, high, thin)
            elsewhere = _elsewhere(fan)
            if distant and not elsewhere:
                # Every chunk that is read is known: fetch them side by side.
                warm((found[place][1], found[place][2]) for place, _, _, _ in reads)
            fanned = None
            if fan is not None:
                fanned = _fanned(plan, body, found, fan, decode, thin, counted, reads)
                if fanned is not None:
                    total, page = fanned
                    found = []
            if fanned is None and distant and elsewhere:
                # Too little for the nodes, or none of them could: read here after all.
                warm((found[place][1], found[place][2]) for place, _, _, _ in reads)
    elif distant:
        ahead = _Ahead(found)
    # A page in time order without an exact total stops at the first chunk that cannot
    # add to it. Its first chunks are read here, as many as the workers would not be
    # asked for; when the page is still open after those (few matches in a chunk, or
    # chunks whose times overlap), the workers read the rest, a batch at a time.
    batches = fan is not None and timed and size > 0 and not exact and thin is None
    opened = 0               # chunks read here
    passed = 0               # the targets before this one were read by the workers
    # The best `size` milliseconds among the documents of the page so far, the worst
    # of them first: a row beyond that one cannot enter the page. Documents at the
    # millisecond the page starts after are not counted, since some of them are
    # before the place it starts.
    edge: List[int] = []

    def note(docs: Iterable[LazyDoc]) -> None:
        for doc in docs:
            millis = doc.time_ns // 1000000
            if after_ms is not None and \
                    ((millis >= after_ms) if descending else (millis <= after_ms)):
                continue
            key = millis if descending else -millis
            if len(edge) < size:
                heapq.heappush(edge, key)
            elif key > edge[0]:
                heapq.heapreplace(edge, key)

    for place, (index, segment, ordinal, position) in enumerate(found):
        searchguard.check()
        if place < passed:
            continue
        info = segment.chunks[ordinal]
        # The millisecond of the last document of a page in time order that is full.
        bound: Optional[int] = None
        if timed and size > 0:
            if len(edge) >= size:
                bound = edge[0] if descending else -edge[0]
            elif full:
                bound = page[size - 1].time_ns // 1000000
        # Every row of the chunk lies in the time range the query requires.
        within = (low is None or info.min_ns >= low) and (high is None or info.max_ns < high)
        inside = whole and within
        can_page = size > 0
        beyond = False
        if can_page and not timed:
            can_page = not full          # no order asked for: any `size` matches will do
            beyond = full
        elif can_page:
            newest, oldest = info.max_ns // 1000000, info.min_ns // 1000000
            if after_ms is not None and \
                    ((oldest > after_ms) if descending else (newest < after_ms)):
                can_page = False         # every row is before the place the page starts
            elif bound is not None:
                if (newest < bound) if descending else (oldest > bound):
                    can_page = False     # no row can enter the page, nor one of a later chunk
                    beyond = True
        if not can_page and thin is None:
            if not exact:
                lower_bound = True
                if beyond:
                    break
                continue
            if inside:
                total += info.rows
                continue
        if batches and opened >= fan.min_chunks:
            read = _batch(plan, body, found, place, fan, decode, whole, low, high, bound,
                          distant)
            if read is None:
                batches = False     # too little is left, or the workers cannot be used
            else:
                matches, more, passed, passed_over = read
                total += matches
                lower_bound = lower_bound or passed_over
                note(more)
                page = page_of(plan, page + more)[:size]
                full = len(page) >= size
                continue
        opened += 1
        if ahead is not None:
            ahead.reach(place)
        view = _View(decode(segment.chunk_bytes(ordinal)), info, index)
        rows: Optional[List[int]] = None      # None: every row of the chunk
        docs: Optional[List[LazyDoc]] = None  # the matching documents, when they were built
        count = view.count
        if not inside:
            rows, docs = memos.match(view, need, segment, ordinal, within)
            count = len(rows)
        total += count
        if thin is not None and count:
            thin.position = position
            if not thin.add_rows(view, rows):
                if docs is None:
                    docs = view.docs(rows)
                for doc in docs:
                    thin.add(doc)
            thin.settle()
        if can_page and count:
            if docs is None:
                wanted = _page_rows(view, range(view.count) if rows is None else rows,
                                    plan, size, descending, after_ms, bound)
                docs = view.docs(None if len(wanted) == view.count else wanted) \
                    if len(wanted) else []
            page.extend(docs)
            if timed:
                note(docs)
            if not full or len(page) >= max(size * _PAGE_SLACK, size + 256):
                page = page_of(plan, page)[:size]
                full = len(page) >= size
    if size:
        page = page_of(plan, page)[:size]
    aggregations = None
    if thin is not None and not declined:
        aggregations = thin.aggregated(body.get("aggs", body.get("aggregations", {})))
        if aggregations is None and thin.weigh:
            return None
    response = respond(plan, [], total=total, page=page,
                       aggregated=thin.docs if thin is not None and aggregations is None
                       else None, aggregations=aggregations)
    if lower_bound:
        response["hits"]["total"] = {"value": max(total, len(response["hits"]["hits"])),
                                     "relation": "gte"}
    response["took"] = max(1, int((time.time() - started) * 1000))
    return response
