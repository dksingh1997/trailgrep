"""What a query needs, so that chunks and rows that cannot match are never read.

A search body is turned into a *need*: a condition every matching event satisfies. It
is weaker than the query (it may let through events that do not match) and never
stronger, so skipping what fails the need loses no result. The engine then checks the
rows that are left with the query itself.

A need is one of

    ("any",)                 nothing is known: every chunk and row is a candidate
    ("none",)                no event can match
    ("tok", token)           the event has this token in `_all` or in a leaf; a token
                             written `10.0` is two neighbouring short numbers
    ("sub", needle)          some leaf of the event holds these ASCII letters and digits
    ("type", value)          the event's `_type` is this value
    ("and", [need, ...])     all of them
    ("or", [need, ...])      at least one of them

`tok` is answered for a chunk by the token index and for a row by a search of the
chunk's text. `sub` and `type` come from the fields that are not in `_all` (`_type`,
`_id`, `_file`) and from wildcards: `type` is answered per chunk by the chunk's list of
types, `sub` only per row. A `not` gives nothing (`any`): what an event lacks cannot be
read from an index of what chunks hold. A comparison gives nothing either, except on
`_time`, which is read separately by `time_bounds`.

The rules follow the matchers in `trailgrep.engine.fake` clause by clause; when one of
those changes, the rule here must still be implied by it.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Dict, List, Optional, Tuple

from ..fake import (_ALL, _DATETIME, _DYNAMIC, _FLOAT, _INT, _RAW, _RAW_FAST, _bound_nanos,
                    _kind, _nanos, _tokens)
from .rows import LONG_KEY, pair_keys

__all__ = ["ANY", "NONE", "need_of", "time_bounds", "strip_time", "chunk_mask",
           "row_candidates", "needles_of", "tokens_of", "first_of"]

Need = Tuple[Any, ...]
ANY: Need = ("any",)
NONE: Need = ("none",)

_RUN = re.compile(r"[a-z0-9]+")
_PIECE = re.compile(r"(?:\\.|[^*?\\])+")


def _all_of(parts: List[Need]) -> Need:
    out: List[Need] = []
    for part in parts:
        if part == NONE:
            return NONE
        if part == ANY:
            continue
        if part[0] == "and":
            out.extend(part[1])
        else:
            out.append(part)
    if not out:
        return ANY
    return out[0] if len(out) == 1 else ("and", out)


def _one_of(parts: List[Need]) -> Need:
    out: List[Need] = []
    for part in parts:
        if part == ANY:
            return ANY
        if part == NONE:
            continue
        if part[0] == "or":
            out.extend(part[1])
        else:
            out.append(part)
    if not out:
        return NONE
    return out[0] if len(out) == 1 else ("or", out)


def _tokens_need(tokens: List[Optional[str]]) -> Need:
    """Every token of a phrase. A token the engine drops (None) can match nothing."""
    if not tokens or None in tokens:
        return NONE
    return _all_of([("tok", token) for token in dict.fromkeys(tokens)]
                   + [("tok", key) for key in dict.fromkeys(pair_keys(tokens))])


def _runs_need(text: str) -> Need:
    """The runs of ASCII letters and digits of a value that is compared as a whole."""
    return _all_of([("sub", run) for run in dict.fromkeys(_RUN.findall(text.lower()))])


def _number_texts(text: str) -> List[str]:
    """The ways a number leaf equal to the number in `text` is written in an event: an
    integer as its digits, a float as its `repr`. `text` itself is first."""
    out = [text]
    try:
        if _INT.match(text):
            number = int(text)
            out.append(str(number))
            out.append(repr(float(number)))
        else:
            value = float(text)
            out.append(repr(value))
            if value == int(value):
                out.append(str(int(value)))
    except (OverflowError, ValueError):
        pass
    return list(dict.fromkeys(out))


def _written_need(form: str) -> Need:
    """What an event needs to hold a leaf that is written `form`. A form with a token
    too long for the index (a number of hundreds of digits) can be in any event."""
    tokens = _tokens(form)
    return ANY if None in tokens else _tokens_need(tokens)


def _typed_need(text: str, plain: Need) -> Need:
    """What a phrase or term on a dynamic field needs, given that its text is also read
    as a typed value (`fake._typed_test`): a number matches number leaves of that
    value however they are written, `true` and `false` match booleans (which are
    written as that word), and a timestamp matches a date to the second in any
    spelling, which no token settles."""
    if _INT.match(text) or _FLOAT.match(text):
        return _one_of([plain] + [_written_need(form) for form in _number_texts(text)])
    if text in ("true", "false"):
        return _one_of([plain, ("tok", text)])
    if _bound_nanos(text) is not None:
        return ANY
    return plain


def _value_of(spec: Any) -> Tuple[Any, bool]:
    if isinstance(spec, dict):
        return spec.get("value"), bool(spec.get("case_insensitive", False))
    return spec, False


def _raw_need(name: str, text: str) -> Need:
    """A field that is compared as a whole value: the chunk's `_type` list, or the key
    the index holds for an `_id` or a `_file`, and the value's text in the row. Not for
    an `_id`, which a row need not hold (`rows.ID_PLACE`)."""
    if name == "_type":
        return _all_of([("type", text), _runs_need(text)])
    if name == "_id":
        return ("tok", name + "=" + text)
    return _all_of([("tok", name + "=" + text), _runs_need(text)])


def _term_need(name: str, kind: str, value: Any, insensitive: bool = False) -> Need:
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        return ANY
    text = value if isinstance(value, str) else repr(value)
    if kind in (_RAW, _RAW_FAST):
        if name == "_long":
            # The index holds a key for every long value an event names.
            return ANY if insensitive else ("tok", LONG_KEY + text)
        # Without regard to case the `_type` list of a chunk, which holds the values
        # as they are written, cannot be asked.
        if insensitive:
            return ANY if name == "_id" else _runs_need(text)
        return _raw_need(name, text)
    if kind != _DYNAMIC and kind != _ALL:
        return ANY
    plain: Need = ("tok", text.lower())
    return _typed_need(text, plain) if kind == _DYNAMIC else plain


def _wildcard_need(kind: str, pattern: str) -> Need:
    """The literal pieces of a glob are inside whatever it matches: a token for `_all`
    and a dynamic field, the whole value for a raw field. Only their runs of ASCII
    letters and digits are used, which every leaf that holds the piece holds."""
    if kind == _DATETIME:
        return ANY
    needs: List[Need] = []
    for piece in _PIECE.findall(pattern):
        literal = re.sub(r"\\(.)", r"\1", piece)
        needs.append(_runs_need(literal))
    return _all_of(needs)


def need_of(query: Any) -> Need:
    """The need of one query clause. Anything not understood needs nothing."""
    if not isinstance(query, dict) or len(query) != 1:
        return ANY
    kind, body = next(iter(query.items()))
    try:
        if kind == "bool":
            return _bool_need(body)
        if kind == "match_phrase":
            name, value = next(iter(body.items()))
            if isinstance(value, dict):
                value = value.get("query")
            if not isinstance(value, str):
                return ANY
            field = _kind(name)
            if field in (_RAW, _RAW_FAST):
                return _raw_need(name, value) if name != "_long" else ("tok", LONG_KEY + value)
            if field == _DATETIME:
                return ANY
            plain = _tokens_need(_tokens(value))
            return _typed_need(value, plain) if field == _DYNAMIC else plain
        if kind == "term":
            name, spec = next(iter(body.items()))
            value, insensitive = _value_of(spec)
            return _term_need(name, _kind(name), value, insensitive)
        if kind == "terms":
            name, values = next(iter(body.items()))
            if not isinstance(values, list):
                return ANY
            field = _kind(name)
            return _one_of([_term_need(name, field, value) for value in values])
        if kind == "wildcard":
            name, spec = next(iter(body.items()))
            value = _value_of(spec)[0]
            if name == "_id" or not isinstance(value, str):
                return ANY           # a row need not hold its `_id`
            return _wildcard_need(_kind(name), value)
    except (AttributeError, StopIteration, TypeError):
        return ANY
    return ANY


def _clauses(value: Any) -> List[Any]:
    if isinstance(value, dict):
        return [value]
    return value if isinstance(value, list) else []


def _bool_need(body: Any) -> Need:
    if not isinstance(body, dict):
        return ANY
    required = _clauses(body.get("must", [])) + _clauses(body.get("filter", []))
    should = _clauses(body.get("should", []))
    minimum = body.get("minimum_should_match")
    if minimum is None:
        minimum = 0 if required or not should else 1
    parts = [need_of(clause) for clause in required]
    if isinstance(minimum, int) and not isinstance(minimum, bool) and minimum > 0:
        parts.append(_one_of([need_of(clause) for clause in should]))
    return _all_of(parts)


# --------------------------------------------------------------------------- time


def time_bounds(query: Any) -> Tuple[Optional[int], Optional[int]]:
    """`(low, high)` in epoch nanoseconds such that every matching event has
    `low <= _time < high`; None for an open end. Read from the `range` clauses on
    `_time` that the query requires (at the top, or under `must` / `filter`)."""
    low: Optional[int] = None
    high: Optional[int] = None
    todo = [query]
    while todo:
        clause = todo.pop()
        if not isinstance(clause, dict) or len(clause) != 1:
            continue
        kind, body = next(iter(clause.items()))
        if kind == "bool" and isinstance(body, dict):
            todo.extend(_clauses(body.get("must", [])))
            todo.extend(_clauses(body.get("filter", [])))
        elif kind == "range" and isinstance(body, dict) and len(body) == 1 and "_time" in body:
            spec = body["_time"]
            if not isinstance(spec, dict):
                continue
            for key, value in spec.items():
                stamp = _nanos(value)
                if stamp is None:
                    continue
                if key in ("gte", "gt"):
                    bound = stamp + (1 if key == "gt" else 0)
                    low = bound if low is None else max(low, bound)
                elif key in ("lt", "lte"):
                    bound = stamp + (1 if key == "lte" else 0)
                    high = bound if high is None else min(high, bound)
    return low, high


_EVERYTHING = {"match_all": {}}


def strip_time(query: Any) -> Any:
    """The query without the `range` clauses on `_time` that `time_bounds` reads: each
    is replaced by `match_all`. For an event whose time lies inside the bounds the
    result matches exactly when the query does, and it no longer reads the time, so
    events that differ only in their time get one answer. Returns `query` itself when
    there is nothing to take out."""
    if not isinstance(query, dict) or len(query) != 1:
        return query
    kind, body = next(iter(query.items()))
    if kind == "range" and isinstance(body, dict) and len(body) == 1 and "_time" in body \
            and isinstance(body["_time"], dict):
        return _EVERYTHING
    if kind != "bool" or not isinstance(body, dict):
        return query
    changed = False
    out = dict(body)
    for key in ("must", "filter"):
        if key not in body:
            continue
        given = body[key]
        clauses = _clauses(given)
        stripped = [strip_time(clause) for clause in clauses]
        if any(new is not old for new, old in zip(stripped, clauses)):
            changed = True
            out[key] = stripped[0] if isinstance(given, dict) else stripped
    return {"bool": out} if changed else query


# --------------------------------------------------------------------------- chunks and rows


def chunk_mask(need: Need, lookup: Callable[[str], int], types: Callable[[str], int],
               everything: int) -> int:
    """A bitmap of the chunks that can hold an event with this need. `lookup(token)`
    and `types(value)` give the chunks that hold a token or a `_type`; `everything`
    has a bit for every chunk."""
    kind = need[0]
    if kind == "tok":
        return lookup(need[1]) & everything
    if kind == "type":
        return types(need[1]) & everything
    if kind == "and":
        mask = everything
        for part in need[1]:
            mask &= chunk_mask(part, lookup, types, everything)
            if not mask:
                break
        return mask
    if kind == "or":
        mask = 0
        for part in need[1]:
            mask |= chunk_mask(part, lookup, types, everything)
            if mask == everything:
                break
        return mask
    return 0 if kind == "none" else everything


def tokens_of(need: Need) -> List[str]:
    """The tokens `chunk_mask` may ask the token index for, each once."""
    found: Dict[str, None] = {}

    def walk(part: Need) -> None:
        if part[0] == "tok":
            found[part[1]] = None
        elif part[0] in ("and", "or"):
            for each in part[1]:
                walk(each)

    walk(need)
    return list(found)


def _rarity(need: Need) -> int:
    """A guess at how few chunks hold the tokens a need asks for: the length of its
    token, the best of the parts of an "and", the worst of the parts of an "or"."""
    kind = need[0]
    if kind == "tok":
        return len(need[1])
    if kind == "and":
        return max(_rarity(part) for part in need[1])
    if kind == "or":
        return min(_rarity(part) for part in need[1])
    return 0


def first_of(need: Need) -> Need:
    """A need that `need` implies and that asks the token index for fewer tokens: of the
    parts of an "and" that ask for tokens it keeps one, the part whose tokens are
    likely to be in the fewest chunks, which is taken to be the one with the longest.

    A search asks a token index in a bucket for this first, and for the other tokens
    only where the first ones were found: a search for an address or an identifier of
    several tokens then reads one slice of the index of a segment that does not hold
    it, and not one slice for each token. `need` itself when there is nothing to leave
    out."""
    kind = need[0]
    if kind == "or":
        parts = [first_of(part) for part in need[1]]
        return need if parts == list(need[1]) else ("or", parts)
    if kind != "and":
        return need
    asking = [part for part in need[1] if tokens_of(part)]
    if not asking:
        return need
    best = max(asking, key=_rarity)          # the first of the rarest
    kept = [part for part in need[1] if not tokens_of(part)] + [first_of(best)]
    if len(asking) == 1 and kept[-1] == best:
        return need
    return kept[0] if len(kept) == 1 else ("and", kept)


def _needle(need: Need) -> Optional[bytes]:
    text = need[1]
    if need[0] in ("tok", "sub") and text and text.isascii() and text.isalnum() \
            and text == text.lower():
        return text.encode("ascii")
    return None


def needles_of(need: Need) -> Optional[List[bytes]]:
    """Needles that every row which satisfies the need holds, when the need names some
    outright (a token, a part of one, or all of several); None otherwise. For a need
    made from one clause on the text of the whole event, the one value that satisfies
    the clause holds them all."""
    kind = need[0]
    if kind in ("tok", "sub"):
        needle = _needle(need)
        return None if needle is None else [needle]
    if kind == "and":
        out: List[bytes] = []
        for part in need[1]:
            for needle in needles_of(part) or ():
                if needle not in out:
                    out.append(needle)
        return out or None
    return None


def row_candidates(need: Need, chunk: Any, cache: Optional[Dict[bytes, List[int]]] = None,
                   cheap: bool = False) -> Optional[List[int]]:
    """The rows of a decoded chunk that can satisfy the need, sorted; None for all of
    them. `chunk.find(needle)` gives the rows whose text holds a needle. With `cheap`,
    of several needles that must all be there only the longest is asked for: for a
    caller whose check of a row costs little, since every needle is a pass over the
    whole chunk."""
    kind = need[0]
    if kind in ("tok", "sub"):
        needle = _needle(need)
        if needle is None:
            return None
        if cache is None:
            return chunk.find(needle)
        found = cache.get(needle)
        if found is None:
            found = cache[needle] = chunk.find(needle)
        return found
    if kind == "and":
        rows: Optional[List[int]] = None
        # A needle of one or two characters is in most rows, and finding them all costs
        # more than it leaves out: it is not asked for when a longer one is.
        direct = [needle for needle in [_needle(part) for part in need[1]
                                        if part[0] in ("tok", "sub")] if needle is not None]
        longest = max(direct, key=len) if direct else b""
        if cheap and len(longest) >= 3:
            return row_candidates(("tok", longest.decode("ascii")), chunk, cache)
        for part in need[1]:
            if len(longest) >= 3 and part[0] in ("tok", "sub"):
                needle = _needle(part)
                if needle is not None and len(needle) < 3:
                    continue
            found = row_candidates(part, chunk, cache, cheap)
            if found is None:
                continue
            if rows is None:
                rows = found
            else:
                keep = set(found)
                rows = [row for row in rows if row in keep]
            if not rows:
                return []
        return rows
    if kind == "or":
        union: set = set()
        for part in need[1]:
            found = row_candidates(part, chunk, cache, cheap)
            if found is None:
                return None
            union.update(found)
        return sorted(union)
    return [] if kind == "none" else None
