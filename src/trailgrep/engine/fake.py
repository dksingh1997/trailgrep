"""An in-memory engine for tests that behaves like Quickwit 0.9.3 for the DSL Trailgrep emits.

`FakeEngine` implements the `trailgrep.engine.Engine` protocol (`search`, `list_indexes`) and
the write-side methods of `QuickwitEngine` (`ingest`, `create_index`, `index_exists`,
`delete_index`, `health`), plus `add(index, events)`.

It models the index template of docs/spec/event-model.md, section 5:

- `_all`: text, `default` tokenizer with positions, not stored, no value column.
- `_type`: one raw term per value, with a value column. `_id`, `_file`: raw term only.
- `_time`, `_ingest_time`: datetimes.
- every other path: a dynamic field. String leaves are tokenised (`default` tokenizer,
  positions kept) and also kept whole in a value column. Numbers and booleans are typed
  values with no tokens.

Anything outside the DSL listed in `_QUERY_TYPES` and `_AGG_TYPES` raises `EngineError`, so
a test fails when the query layer emits something Quickwit was never asked in the spike.

Index profiles (event-model.md, section 7): `create_index(..., profile=)` keeps the profile
and `index_caps(name)` returns it. A search over an index without field tokens refuses
`match_phrase`, `term`, `terms` and `wildcard` on a dynamic field, and a search over an
index without positions refuses a `match_phrase` of several tokens on `_all` (ASSUMED: the
real engine answers both with an error rather than with no hits).

An index whose profile keeps value columns for some roots only (`IndexCaps.columns`, the
`slim` profile) has nothing of its own for a field outside them. Measured on Quickwit
0.9.3: a `range`, a `match_phrase` and an aggregation on such a field are refused with
400, `exists` finds nothing, and `field_types` does not list the field. Here `exists` is
refused as well, so that a test fails when the query layer asks it.

Measured on a live node and modelled here: a string of 255 bytes or more is in no value
column (`exists`, `range` and aggregations pass it over) and a token of 255 bytes or more
is not indexed; `_long` (the paths that hold such strings, built here like ingest builds
it) answers `term` and `terms` when the index has `long_paths`; a phrase that reads as a
number matches integers and floats of that value; `exists` on an object is true when any
leaf below it exists; sort values are milliseconds, and `_shard_doc` is a tie-breaker for
`search_after`.

A string leaf of a dynamic field in RFC 3339 form is a date value, not text (`DATE_FORM`,
measured: a date, any one character, a time with seconds, an optional fraction, and `Z`,
`z` or an offset written with a colon; without a zone, without seconds or with `+0530` it
stays text). A date value

- is kept as an instant, in nanoseconds in a signed 64-bit number: a year outside
  1677-09-21 .. 2262-04-11 wraps around into that range (measured: `0001-01-01T00:00:00Z`
  comes back as a date in 1754);
- comes back, in `_source` and as a `terms` bucket, in UTC with `Z` and without the
  trailing zeros of the fraction, whatever was written (`stored_event`); `_all` keeps the
  tokens of the string as written;
- has no tokens in its field; a phrase or term that is a timestamp matches it to the
  second;
- is compared as an instant by a `range` whose bounds are all timestamps. A bound outside
  the 64-bit range wraps around like a stored value (measured: `0001-..` to `9999-..` is
  the range from 1754 to 1816, and finds no date outside it). A range with timestamp
  bounds still compares text values as text.

`_time` and `_ingest_time` come back in the same UTC form. `min`, `max` and `stats` on
`_time` answer in nanoseconds since the epoch, as floats, at the millisecond precision of
its value column.

`field_types` answers like `QuickwitEngine.field_types`, from the events in range.

Two switches model engine behaviour that the fake otherwise leaves out, both off by
default: `integer_columns` (a fractional `range` bound on a column of whole numbers is
read as its integer part, inclusive) and `lazy_totals` (without `track_total_hits: true`
the hit count is a lower bound, here the number of hits returned).

Behaviour that is assumed rather than verified against a live node is marked ASSUMED in
the comments; `tests/query/test_query_engine_live.py` compares this class with a real node.
"""

import datetime
import re
import uuid
from .. import searchlimits
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from .contract import checked_origins, exact_total
from . import (DEFAULT_PROFILE, INDEX_NAME, INDEX_PREFIX, MAX_PAGE, PROFILES, EngineError,
               IndexCaps, caps_for, has_column, weakest_caps, with_time_range)
from ..core.flatten import (ALL_FIELD, LONG_FIELD, all_values, flatten, is_long_value,
                            long_value_paths)
from ..core.jsonnumber import FLOAT_MOST as _FLOAT_MOST
from ..core.timeutil import TimeError, parse_rfc3339
from ..core.tokenize import MAX_TOKEN_BYTES

__all__ = ["FakeEngine", "stored_event"]

#: A `range` bound of 255 bytes or more is refused: the real engine panics on it (issue 7136).
MAX_BOUND_BYTES = 254
MAX_BUCKETS = 65000
DEFAULT_SIZE = 10
DEFAULT_PERCENTS = (1.0, 5.0, 25.0, 50.0, 75.0, 95.0, 99.0)

_ALL, _RAW_FAST, _RAW, _DATETIME, _DYNAMIC = "all", "raw_fast", "raw", "datetime", "dynamic"
_KINDS = {ALL_FIELD: _ALL, "_type": _RAW_FAST, "_id": _RAW, "_file": _RAW, LONG_FIELD: _RAW,
          "_time": _DATETIME, "_ingest_time": _DATETIME}
#: The strings of a dynamic field that are date values, as measured on Quickwit 0.9.3:
#: `2026-12-20T10:00:00Z`, with a fraction (nine digits too), with `+05:30`, in lower case,
#: with a space or any other character between the date and the time, and a leap second.
#: Text: no zone, no seconds, an offset without a colon, a date alone.
#: ASSUMED: any ASCII character may stand between the date and the time (measured: `T`,
#: `t`, a space, `x`, `_`), and a fraction longer than nine digits is cut to nine.
DATE_FORM = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})[\x00-\x7f]([0-9]{2}):([0-9]{2}):([0-9]{2})"
                       r"(?:\.([0-9]+))?(?:[Zz]|([+-])([0-9]{2}):([0-9]{2}))\Z", re.DOTALL)
#: Date values are nanoseconds in a signed 64-bit number.
_I64 = 2 ** 63
_MONTH_DAYS = (31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)
#: Set while a search compiles its query: `name -> the numbers of this field are all whole`.
_whole_columns: Optional[Callable[[str], bool]] = None
_TOKEN = re.compile(r"[^\W_]+")
_INT = re.compile(r"[+-]?[0-9]+\Z")
_FLOAT = re.compile(r"[+-]?(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?\Z")
_INTERVAL = re.compile(r"([0-9]+)(ms|s|m|h|d)\Z")
_INTERVAL_MS = {"ms": 1, "s": 1000, "m": 60000, "h": 3600000, "d": 86400000}
_EPOCH = parse_rfc3339("1970-01-01T00:00:00Z")

Matcher = Callable[["_Doc"], bool]


def _bad(message: str) -> EngineError:
    return EngineError("fake engine: " + message, status=400)


def _kind(name: Any) -> str:
    if not isinstance(name, str) or not name:
        raise _bad("a field name must be a non-empty string, not %r" % (name,))
    return _KINDS.get(name, _DYNAMIC)


def _tokens(text: str) -> List[Optional[str]]:
    """Tokens of the `default` tokenizer. A token of 255 bytes or more is dropped but keeps
    its position (None), so a phrase does not match across it."""
    out: List[Optional[str]] = []
    for raw in _TOKEN.findall(text):
        token = raw.lower()
        if len(token) > 63 and len(token.encode("utf-8")) >= MAX_TOKEN_BYTES:
            out.append(None)
        else:
            out.append(token)
    return out


def _civil_days(year: int, month: int, day: int) -> int:
    """Days from 1970-01-01 to a date of the proleptic Gregorian calendar, for any year."""
    year -= 1 if month <= 2 else 0
    era = year // 400
    of_era = year - era * 400
    of_year = (153 * (month + (-3 if month > 2 else 9)) + 2) // 5 + day - 1
    return era * 146097 + of_era * 365 + of_era // 4 - of_era // 100 + of_year - 719468


def _exact_nanos(text: Any) -> Optional[int]:
    """Epoch nanoseconds of a string in `DATE_FORM`, however far from the epoch; None for
    any other string and for a date or time that does not exist."""
    if not isinstance(text, str) or len(text) < 20 or text[4] != "-" or text[7] != "-":
        return None
    match = DATE_FORM.match(text)
    if match is None:
        return None
    year, month, day, hour, minute, second = (int(part) for part in match.groups()[:6])
    fraction, sign, off_hours, off_minutes = match.groups()[6:]
    leap_year = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    if not 1 <= month <= 12 or hour > 23 or minute > 59 or second > 60 \
            or not 1 <= day <= _MONTH_DAYS[month - 1] + (1 if month == 2 and leap_year else 0):
        return None
    offset = 0
    if sign is not None:
        if int(off_hours) > 23 or int(off_minutes) > 59:
            return None
        offset = (int(off_hours) * 3600 + int(off_minutes) * 60) * (1 if sign == "+" else -1)
    nanos = int((fraction or "0").ljust(9, "0")[:9])
    if second == 60:
        # ASSUMED: a leap second is taken only as 23:59:60 UTC and kept as the last
        # nanosecond of that minute. Measured: `2026-12-31T23:59:60Z` is a date.
        second, nanos = 59, 999999999
        if (hour * 3600 + minute * 60 - offset) % 86400 != 23 * 3600 + 59 * 60:
            return None
    seconds = _civil_days(year, month, day) * 86400 + hour * 3600 + minute * 60 + second - offset
    return seconds * 1000000000 + nanos


def _nanos(text: Any) -> Optional[int]:
    """Epoch nanoseconds of the value of a datetime field (`_time`, `_ingest_time`)."""
    if not isinstance(text, str):
        return None
    exact = _exact_nanos(text.strip())
    if exact is not None:
        return exact if -_I64 <= exact < _I64 else None
    try:
        delta = parse_rfc3339(text) - _EPOCH
    except (TimeError, ValueError, OverflowError):
        return None
    return ((delta.days * 86400 + delta.seconds) * 1000000 + delta.microseconds) * 1000


def _date_nanos(text: Any) -> Optional[int]:
    """Epoch nanoseconds when a string leaf of a dynamic field is a date value, else None.
    Only `DATE_FORM` counts: `2026-12-20` and `2026-12-20 10:00:00` stay text. An instant
    outside the signed 64-bit range of nanoseconds wraps around, as measured."""
    exact = _exact_nanos(text)
    if exact is None:
        return None
    return (exact + _I64) % (2 * _I64) - _I64


def _bound_nanos(text: Any) -> Optional[int]:
    """Epoch nanoseconds when a query value is read as a timestamp: a string in
    `DATE_FORM`. Measured: a bound or a phrase outside the 64-bit range wraps around like
    a stored value. `0001-01-01T00:00:00Z .. 9999-12-31T23:59:59Z` is the range from 1754
    to 1816, and the phrase `0001-01-01T00:00:00Z` finds the value that was written so."""
    return _date_nanos(text)


def _date_seconds(text: Any) -> Optional[int]:
    """Epoch seconds of a date value: the precision of a phrase or term on it."""
    nanos = _date_nanos(text)
    return None if nanos is None else nanos // 1000000000


def _date_key(nanos: int) -> str:
    """An instant as the engine writes it, in `_source` and as a `terms` bucket: UTC, `Z`,
    no trailing zeros in the fraction and no fraction for a whole second."""
    seconds, fraction = divmod(nanos, 1000000000)
    days, rest = divmod(seconds, 86400)
    moment = _EPOCH + datetime.timedelta(days=days, seconds=rest)
    # The epoch is UTC. Keep the calendar portion and append the original
    # nanoseconds below, avoiding platform strftime work for every unique time.
    text = moment.isoformat(timespec="seconds")[:19]
    if fraction:
        text += "." + ("%09d" % fraction).rstrip("0")
    return text + "Z"


def _as_stored(value: Any) -> Any:
    if isinstance(value, str):
        moment = _date_nanos(value)
        return value if moment is None else _date_key(moment)
    if isinstance(value, dict):
        return dict((key, _as_stored(item)) for key, item in value.items())
    if isinstance(value, (list, tuple)):
        return [_as_stored(item) for item in value]
    return value


def stored_event(event: Dict[str, Any]) -> Dict[str, Any]:
    """The event as the engine hands it back in `_source`. Measured on Quickwit 0.9.3: a
    string that is a date value, in any dynamic field at any depth, comes back as its
    instant in UTC (`2026-12-20t10:00:00.500+05:30` as `2026-12-20T04:30:00.5Z`), and so
    do `_time` and `_ingest_time`. `_all` is not stored."""
    out: Dict[str, Any] = {}
    for key, value in event.items():
        if key == ALL_FIELD:
            continue
        kind = _KINDS.get(key, _DYNAMIC)
        if kind == _DATETIME:
            moment = _nanos(value)
            out[key] = value if moment is None else _date_key(moment)
        elif kind == _DYNAMIC:
            out[key] = _as_stored(value)
        else:
            out[key] = value
    return out


def _value_kind(leaf: Any) -> str:
    """The `FIELD_KINDS` entry for one leaf of a dynamic field."""
    if isinstance(leaf, bool):
        return "bool"
    if isinstance(leaf, int):
        return "int"
    if isinstance(leaf, float):
        return "float"
    return "date" if _date_nanos(leaf) is not None else "text"


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


class _Doc(object):
    __slots__ = ("source", "leaves", "all_tokens", "time_ns", "ingest_ns", "seq", "index",
                 "long_values", "_token_cache")

    def __init__(self, event: Dict[str, Any], seq: int, index: str, long_paths: bool = True):
        entries = event.get(ALL_FIELD)
        if entries is None:
            entries = all_values(event)
        elif isinstance(entries, str):
            entries = [entries]
        self.source = stored_event(event)
        self.leaves = flatten(self.source)
        self.all_tokens = [_tokens(str(entry)) for entry in entries]
        self.time_ns = _nanos(event.get("_time"))
        ingest = _nanos(event.get("_ingest_time"))
        self.ingest_ns = None if ingest is None else ingest - ingest % 1000000000
        self.seq = seq
        self.index = index
        self.long_values: List[str] = []
        if long_paths:
            given = event.get(LONG_FIELD)
            self.long_values = [str(item) for item in given] if isinstance(given, list) \
                else long_value_paths(event)
        self._token_cache: Dict[str, List[List[Optional[str]]]] = {}

    def text_tokens(self, name: str) -> List[List[Optional[str]]]:
        """Token lists of the string leaves of a dynamic field (or the entries of `_all`)."""
        if name == ALL_FIELD:
            return self.all_tokens
        cached = self._token_cache.get(name)
        if cached is None:
            cached = [_tokens(leaf) for leaf in self.leaves.get(name, ())
                      if isinstance(leaf, str) and _date_seconds(leaf) is None]
            self._token_cache[name] = cached
        return cached

    def raw_values(self, name: str) -> List[str]:
        if name == LONG_FIELD:
            return self.long_values
        return [leaf for leaf in self.leaves.get(name, ()) if isinstance(leaf, str)]

    def column(self, name: str) -> List[Any]:
        """Values in the value column of a dynamic field: what `range`, `exists` and
        aggregations see."""
        out = []
        for leaf in self.leaves.get(name, ()):
            if isinstance(leaf, str) and is_long_value(leaf):
                continue
            out.append(leaf)
        return out

    def present(self, name: str) -> bool:
        """`exists`: a value in the column of the field or of any field below it."""
        if self.column(name):
            return True
        below = name + "."
        return any(path.startswith(below) and self.column(path) for path in self.leaves)

    def datetime(self, name: str) -> Optional[int]:
        return self.time_ns if name == "_time" else self.ingest_ns


# --------------------------------------------------------------------------- queries


def _single(body: Any, what: str) -> Tuple[str, Any]:
    if not isinstance(body, dict) or len(body) != 1:
        raise _bad("%s must be an object with exactly one key, got %r" % (what, body))
    return next(iter(body.items()))


def _has_phrase(tokens: List[Optional[str]], phrase: List[Optional[str]]) -> bool:
    size = len(phrase)
    if size == 1:
        return phrase[0] in tokens
    first = phrase[0]
    for start in range(len(tokens) - size + 1):
        if tokens[start] == first and tokens[start:start + size] == phrase:
            return True
    return False


def _typed_test(text: str) -> Optional[Callable[[Any], bool]]:
    """How a phrase or term on a dynamic field reads its text as a typed value: a number
    matches integer and float leaves of that value, `true` and `false` match booleans, and
    an RFC 3339 time matches the string leaves indexed as that date, to the second."""
    if _INT.match(text) or _FLOAT.match(text):
        number = int(text) if _INT.match(text) else float(text)
        return lambda leaf: _is_number(leaf) and leaf == number
    if text in ("true", "false"):
        flag = text == "true"
        return lambda leaf: leaf is flag
    moment = _bound_nanos(text)
    if moment is not None:
        seconds = moment // 1000000000
        return lambda leaf: _date_seconds(leaf) == seconds
    return None


def _compile_match_phrase(body: Any) -> Matcher:
    name, value = _single(body, "match_phrase")
    if isinstance(value, dict):
        if set(value) != set(["query"]):
            raise _bad("match_phrase supports only `query`, got %r" % (sorted(value),))
        value = value["query"]
    if not isinstance(value, str):
        raise _bad("match_phrase needs a string, got %r" % (value,))
    kind = _kind(name)
    if kind == _DATETIME:
        raise _bad("match_phrase on the datetime field %s" % name)
    if kind in (_RAW, _RAW_FAST):
        return lambda doc: value in doc.raw_values(name)
    phrase = _tokens(value)
    if None in phrase:
        phrase = []  # a dropped token leaves a hole no document can fill
    typed = _typed_test(value) if kind == _DYNAMIC else None

    def matches(doc: _Doc) -> bool:
        if phrase:
            for tokens in doc.text_tokens(name):
                if _has_phrase(tokens, phrase):
                    return True
        if typed is not None:
            for leaf in doc.leaves.get(name, ()):
                if typed(leaf):
                    return True
        return False

    return matches


def _term_value(spec: Any, what: str, extra: Tuple[str, ...] = ()) -> Tuple[Any, bool]:
    insensitive = False
    if isinstance(spec, dict):
        unknown = set(spec) - set(("value", "case_insensitive") + extra)
        if unknown or "value" not in spec:
            raise _bad("%s supports only `value` and `case_insensitive`, got %r"
                       % (what, sorted(spec)))
        insensitive = spec.get("case_insensitive", False)
        if not isinstance(insensitive, bool):
            raise _bad("case_insensitive must be a boolean")
        spec = spec["value"]
    return spec, insensitive


def _one_term(name: str, kind: str, value: Any, insensitive: bool) -> Matcher:
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        raise _bad("a term value must be a string or a number, got %r" % (value,))
    text = value if isinstance(value, str) else repr(value)
    if kind == _DATETIME:
        raise _bad("term on the datetime field %s" % name)
    if kind in (_RAW, _RAW_FAST):
        if insensitive:
            low = text.lower()
            return lambda doc: any(leaf.lower() == low for leaf in doc.raw_values(name))
        return lambda doc: text in doc.raw_values(name)
    # A term is not analysed: it must equal an indexed (lower-cased) token.
    wanted = text.lower() if insensitive else text
    typed = _typed_test(text) if kind == _DYNAMIC else None

    def matches(doc: _Doc) -> bool:
        for tokens in doc.text_tokens(name):
            if wanted in tokens:
                return True
        if typed is not None:
            for leaf in doc.leaves.get(name, ()):
                if typed(leaf):
                    return True
        return False

    return matches


def _compile_term(body: Any) -> Matcher:
    name, spec = _single(body, "term")
    value, insensitive = _term_value(spec, "term")
    return _one_term(name, _kind(name), value, insensitive)


def _compile_terms(body: Any) -> Matcher:
    name, values = _single(body, "terms")
    if not isinstance(values, list):
        raise _bad("terms needs a list of values, got %r" % (values,))
    kind = _kind(name)
    tests = [_one_term(name, kind, value, False) for value in values]
    return lambda doc: any(test(doc) for test in tests)


def _glob_test(pattern: str, insensitive: bool) -> Callable[[str], bool]:
    """The wildcard pattern as a test of a whole string. The pattern is cut at its stars:
    the first piece stands at the start, the last at the end, and each piece between them
    is taken at the first place it fits. One regex with `.*` for each star gives the same
    answers but tries every way to place the pieces: n letters and k stars cost n**k steps."""
    flags = re.DOTALL | (re.IGNORECASE if insensitive else 0)
    pieces: List[List[str]] = [[]]
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\" and i + 1 < len(pattern):
            pieces[-1].append(re.escape(pattern[i + 1]))
            i += 2
            continue
        if ch == "*":
            pieces.append([])
        else:
            pieces[-1].append("." if ch == "?" else re.escape(ch))
        i += 1
    # Every item of a piece is one character of the text, so a piece has a fixed length.
    sizes = [len(piece) for piece in pieces]
    compiled = [re.compile("".join(piece), flags) for piece in pieces]
    if len(pieces) == 1:
        whole = compiled[0].fullmatch
        return lambda text: whole(text) is not None
    first, last = compiled[0].match, compiled[-1].match
    first_size, last_size = sizes[0], sizes[-1]
    middle = [compiled[k].search for k in range(1, len(pieces) - 1) if sizes[k]]

    def test(text: str) -> bool:
        end = len(text) - last_size
        if end < first_size:
            return False
        if first(text, 0, first_size) is None or last(text, end) is None:
            return False
        at = first_size
        for search in middle:
            found = search(text, at, end)
            if found is None:
                return False
            at = found.end()
        return True

    return test


def _compile_wildcard(body: Any) -> Matcher:
    name, spec = _single(body, "wildcard")
    value, insensitive = _term_value(spec, "wildcard")
    if not isinstance(value, str):
        raise _bad("wildcard needs a string pattern, got %r" % (value,))
    kind = _kind(name)
    if kind == _DATETIME:
        raise _bad("wildcard on the datetime field %s" % name)
    fullmatch = _glob_test(value, insensitive)
    if kind in (_RAW, _RAW_FAST):
        return lambda doc: any(fullmatch(leaf) for leaf in doc.raw_values(name))

    def matches(doc: _Doc) -> bool:
        # One token at a time; numbers and booleans have no tokens.
        for tokens in doc.text_tokens(name):
            for token in tokens:
                if token is not None and fullmatch(token):
                    return True
        return False

    return matches


def _compile_exists(body: Any) -> Matcher:
    if not isinstance(body, dict) or set(body) != set(["field"]):
        raise _bad("exists must be {\"field\": name}, got %r" % (body,))
    name = body["field"]
    kind = _kind(name)
    if kind in (_ALL, _RAW):
        raise _bad("exists on %s, which has no value column" % name)
    if kind == _DATETIME:
        return lambda doc: doc.datetime(name) is not None
    if kind == _RAW_FAST:
        return lambda doc: bool(doc.raw_values(name))
    return lambda doc: doc.present(name)


def _engine_numeric_bounds(name: str, bounds: List[Tuple[str, Any]]) -> List[Tuple[str, Any]]:
    """With `integer_columns`: a fractional bound on a column of whole numbers is read as
    its integer part and keeps the row at it, as measured on Quickwit 0.9.3."""
    if _whole_columns is None or not _whole_columns(name):
        return bounds
    out = []
    for key, bound in bounds:
        if isinstance(bound, float) and bound == bound and abs(bound) < 1e300 and bound != int(bound):
            out.append(("gte" if key in ("gt", "gte") else "lte", int(bound)))
        else:
            out.append((key, bound))
    return out


_BOUND_TESTS = {
    "gt": lambda value, bound: value > bound,
    "gte": lambda value, bound: value >= bound,
    "lt": lambda value, bound: value < bound,
    "lte": lambda value, bound: value <= bound,
}


def _within(value: Any, bounds: List[Tuple[str, Any]]) -> bool:
    for key, bound in bounds:
        if not _BOUND_TESTS[key](value, bound):
            return False
    return True


def _compile_range(body: Any) -> Matcher:
    name, spec = _single(body, "range")
    if not isinstance(spec, dict) or not spec or set(spec) - set(_BOUND_TESTS):
        raise _bad("range supports gt, gte, lt and lte, got %r" % (spec,))
    kind = _kind(name)
    if kind in (_ALL, _RAW):
        raise _bad("range on %s, which has no value column" % name)
    values = list(spec.values())
    if any(isinstance(value, bool) for value in values):
        raise _bad("range bounds cannot be booleans")
    all_text = all(isinstance(value, str) for value in values)
    all_numbers = all(_is_number(value) for value in values)
    if kind == _DATETIME:
        if not all_text:
            raise _bad("range on %s needs RFC 3339 strings, got %r" % (name, spec))
        stamps = [(key, _nanos(value)) for key, value in spec.items()]
        if any(stamp is None for _, stamp in stamps):
            raise _bad("range on %s: not an RFC 3339 time in %r" % (name, spec))

        def in_time(doc: _Doc) -> bool:
            moment = doc.datetime(name)
            return moment is not None and _within(moment, stamps)

        return in_time
    if not (all_text or all_numbers):
        raise _bad("range bounds must be all strings or all numbers, got %r" % (spec,))
    bounds = list(spec.items())
    if all_text:
        for value in values:
            if len(value.encode("utf-8")) > MAX_BOUND_BYTES:
                raise EngineError("fake engine: a range bound of 255 bytes or more panics "
                                  "Quickwit 0.9.3 (issue 7136)", status=500)
    if kind == _RAW_FAST:
        if not all_text:
            raise _bad("range on %s needs string bounds" % name)
        return lambda doc: any(_within(leaf, bounds) for leaf in doc.raw_values(name))
    numeric = bounds
    if all_text:
        # String bounds that all read as numbers are also applied to number leaves.
        numeric = None
        if all(_FLOAT.match(value) for value in values):
            numeric = [(key, int(value) if _INT.match(value) else float(value))
                       for key, value in bounds]
    if numeric is not None:
        numeric = _engine_numeric_bounds(name, numeric)
    instants = None
    if all_text:
        # Bounds that are all timestamps the engine can hold compare date values as
        # instants. Any other bound leaves the date values out.
        instants = [(key, _bound_nanos(value)) for key, value in bounds]
        if any(stamp is None for _, stamp in instants):
            instants = None

    def in_range(doc: _Doc) -> bool:
        for leaf in doc.column(name):
            if isinstance(leaf, bool):
                continue  # ASSUMED: a range never matches a boolean leaf
            if isinstance(leaf, str):
                moment = _date_nanos(leaf)
                if moment is not None:
                    # A date value: never compared as text.
                    if instants is not None and _within(moment, instants):
                        return True
                elif all_text and _within(leaf, bounds):
                    return True
            elif numeric is not None and _within(leaf, numeric):
                return True
        return False

    return in_range


def _clauses(value: Any, what: str) -> List[Matcher]:
    if isinstance(value, dict):
        value = [value]
    if not isinstance(value, list):
        raise _bad("bool.%s must be a query or a list of queries" % what)
    return [_compile_query(item) for item in value]


def _compile_bool(body: Any) -> Matcher:
    if not isinstance(body, dict):
        raise _bad("bool must be an object")
    unknown = set(body) - set(("must", "filter", "should", "must_not", "minimum_should_match"))
    if unknown:
        raise _bad("bool does not support %r" % (sorted(unknown),))
    required = _clauses(body.get("must", []), "must") + _clauses(body.get("filter", []), "filter")
    should = _clauses(body.get("should", []), "should")
    must_not = _clauses(body.get("must_not", []), "must_not")
    minimum = body.get("minimum_should_match")
    if minimum is None:
        minimum = 0 if required or not should else 1
    elif isinstance(minimum, bool) or not isinstance(minimum, int) or minimum < 0:
        raise _bad("minimum_should_match must be a non-negative integer")
    if must_not and not required and not should:
        raise _bad("a bool query with only must_not; add a match_all clause")

    def matches(doc: _Doc) -> bool:
        for clause in required:
            if not clause(doc):
                return False
        for clause in must_not:
            if clause(doc):
                return False
        if minimum:
            found = 0
            for clause in should:
                if clause(doc):
                    found += 1
                    if found >= minimum:
                        return True
            return False
        return True

    return matches


def _compile_match_all(body: Any) -> Matcher:
    if body != {}:
        raise _bad("match_all takes no options, got %r" % (body,))
    return lambda doc: True


_QUERY_TYPES = {
    "match_all": _compile_match_all,
    "match_phrase": _compile_match_phrase,
    "term": _compile_term,
    "terms": _compile_terms,
    "wildcard": _compile_wildcard,
    "exists": _compile_exists,
    "range": _compile_range,
    "bool": _compile_bool,
}


def _compile_query(query: Any) -> Matcher:
    kind, body = _single(query, "a query")
    builder = _QUERY_TYPES.get(kind)
    if builder is None:
        raise _bad("unsupported query type %r" % (kind,))
    return builder(body)


def _check_profile(query: Any, caps: IndexCaps) -> None:
    """Refuse the query forms the index profile cannot answer."""
    kind, body = _single(query, "a query")
    if kind == "bool" and isinstance(body, dict):
        for key in ("must", "filter", "should", "must_not"):
            clauses = body.get(key, [])
            for clause in ([clauses] if isinstance(clauses, dict) else clauses):
                _check_profile(clause, caps)
        return
    if not isinstance(body, dict):
        return
    if kind in ("match_phrase", "term", "terms", "wildcard", "range", "exists"):
        for name in ([body.get("field")] if kind == "exists" else list(body)):
            if isinstance(name, str) and _kind(name) == _DYNAMIC and not has_column(caps, name):
                raise _bad("%s on %s: the %s profile keeps neither tokens nor a value column "
                           "for this field" % (kind, name, caps.profile))
    if kind not in ("match_phrase", "term", "terms", "wildcard"):
        return
    for name, value in body.items():
        if name == LONG_FIELD and not getattr(caps, "long_paths", True):
            raise _bad("%s on _long: this index was made before _long existed" % kind)
        if _kind(name) == _DYNAMIC and not caps.field_tokens:
            raise _bad("%s on %s: the %s profile keeps no tokens per field"
                       % (kind, name, caps.profile))
        if _kind(name) == _ALL and kind == "match_phrase" and not caps.all_positions:
            if isinstance(value, dict):
                value = value.get("query")
            if isinstance(value, str) and len(_tokens(value)) > 1:
                raise _bad("a phrase of several tokens on _all: the %s profile keeps no "
                           "positions" % caps.profile)


# --------------------------------------------------------------------------- aggregations

Aggregation = Callable[[List[_Doc], List[int]], Dict[str, Any]]


def _params(params: Any, what: str, allowed: Tuple[str, ...]) -> Dict[str, Any]:
    if not isinstance(params, dict) or "field" not in params or set(params) - set(allowed):
        raise _bad("%s supports only %s, got %r" % (what, ", ".join(allowed), params))
    return params


def _spend(budget: List[int], buckets: int) -> None:
    budget[0] += buckets
    if budget[0] > MAX_BUCKETS:
        raise EngineError("fake engine: aggregation bucket limit of %d exceeded" % MAX_BUCKETS,
                          status=400)


def _bucket_key(value: Any) -> Tuple[int, Any]:
    """Identity and tie order of a terms bucket: numbers, then strings, then booleans. A
    date value is its instant, so two spellings of one instant share a bucket."""
    if isinstance(value, bool):
        return (2, value)
    if isinstance(value, str):
        moment = _date_nanos(value)
        return (1, value if moment is None else _date_key(moment))
    return (0, value)


def _agg_terms(params: Any, subs: List[Tuple[str, Aggregation]]) -> Aggregation:
    params = _params(params, "terms", ("field", "size", "order"))
    name = params["field"]
    kind = _kind(name)
    if kind not in (_DYNAMIC, _RAW_FAST):
        raise _bad("terms on %s, which is not a value column of text or numbers" % name)
    size = params.get("size", 10)
    if isinstance(size, bool) or not isinstance(size, int) or size < 1:
        raise _bad("terms size must be a positive integer, got %r" % (size,))
    order = params.get("order", {"_count": "desc"})
    if not isinstance(order, dict) or len(order) != 1 \
            or next(iter(order)) not in ("_count", "_key") \
            or next(iter(order.values())) not in ("asc", "desc"):
        raise _bad("terms order must be {\"_count\"|\"_key\": \"asc\"|\"desc\"}, got %r" % (order,))
    by_count = "_count" in order
    descending = next(iter(order.values())) == "desc"

    def run(docs: List[_Doc], budget: List[int]) -> Dict[str, Any]:
        groups: Dict[Tuple[int, Any], List[Any]] = {}
        for doc in docs:
            values = doc.raw_values(name) if kind == _RAW_FAST else doc.column(name)
            seen = set()
            for value in values:
                key = _bucket_key(value)
                if key in seen:
                    continue  # ASSUMED: a document counts once per distinct value
                seen.add(key)
                entry = groups.get(key)
                if entry is None:
                    searchlimits.group(key)
                    groups[key] = [value if key[0] != 1 else key[1], [doc]]
                else:
                    entry[1].append(doc)
        _spend(budget, len(groups))
        keys = sorted(groups)
        if by_count:
            keys.sort(key=lambda key: len(groups[key][1]), reverse=descending)
        elif descending:
            keys.reverse()
        buckets = []
        for key in keys[:size]:
            value, members = groups[key]
            if isinstance(value, bool):
                # ASSUMED: a boolean column reports 0/1 with the word in key_as_string.
                bucket = {"key": 1.0 if value else 0.0, "key_as_string": "true" if value else "false"}
            else:
                bucket = {"key": value}
            bucket["doc_count"] = len(members)
            for sub_name, sub in subs:
                bucket[sub_name] = sub(members, budget)
            buckets.append(bucket)
        other = sum(len(groups[key][1]) for key in keys[size:])
        return {"buckets": buckets, "sum_other_doc_count": other,
                "doc_count_error_upper_bound": 0}

    return run


def _agg_date_histogram(params: Any, subs: List[Tuple[str, Aggregation]]) -> Aggregation:
    params = _params(params, "date_histogram", ("field", "fixed_interval"))
    name = params["field"]
    if _kind(name) != _DATETIME:
        raise _bad("date_histogram on %s, which is not a datetime field" % name)
    match = _INTERVAL.match(str(params.get("fixed_interval", "")))
    if not match or int(match.group(1)) < 1:
        raise _bad("date_histogram needs fixed_interval such as 30s, 5m, 1h or 1d, got %r"
                   % (params.get("fixed_interval"),))
    width = int(match.group(1)) * _INTERVAL_MS[match.group(2)]

    def run(docs: List[_Doc], budget: List[int]) -> Dict[str, Any]:
        groups: Dict[int, List[_Doc]] = {}
        for doc in docs:
            moment = doc.datetime(name)
            if moment is None:
                continue
            millis = moment // 1000000
            key = millis - millis % width
            if key not in groups:
                searchlimits.group(key)
                groups[key] = []
            groups[key].append(doc)
        if not groups:
            return {"buckets": []}
        low, high = min(groups), max(groups)
        _spend(budget, (high - low) // width + 1)
        buckets = []
        for start in range(low, high + 1, width):  # empty buckets in between are returned
            members = groups.get(start, [])
            bucket: Dict[str, Any] = {
                "key": float(start),
                "key_as_string": _date_key(start * 1000000),
                "doc_count": len(members),
            }
            for sub_name, sub in subs:
                bucket[sub_name] = sub(members, budget)
            buckets.append(bucket)
        return {"buckets": buckets}

    return run


def _numbers(docs: List[_Doc], name: str) -> List[Any]:
    """Every number in the value column of a field. Text is ignored, even "42", and so
    is a whole number beyond the largest float: nothing here can add it up (`float()`
    of it raises), and one stored event must not fail every aggregate over its field."""
    out = []
    for doc in docs:
        for leaf in doc.leaves.get(name, ()):
            if _is_number(leaf) and (leaf.__class__ is not int
                                     or -_FLOAT_MOST <= leaf <= _FLOAT_MOST):
                out.append(leaf)
    return out


def _metric_field(params: Any, what: str, allowed: Tuple[str, ...] = ("field",)) -> str:
    name = _params(params, what, allowed)["field"]
    if _kind(name) != _DYNAMIC:
        raise _bad("%s on %s: only dynamic fields are supported" % (what, name))
    return name


def _stats_of(values: List[Any]) -> Dict[str, Any]:
    if not values:
        return {"count": 0, "min": None, "max": None, "sum": 0.0, "avg": None}
    try:
        total = float(sum(values))  # type: Optional[float]
    except OverflowError:
        # Whole numbers that each fit a float and whose sum does not: no sum, no
        # average, as for a field without numbers.
        total = None
    return {"count": len(values), "min": float(min(values)), "max": float(max(values)),
            "sum": total, "avg": None if total is None else total / len(values)}


#: The precision of the value column of a datetime field, in nanoseconds (the index template).
_COLUMN_PRECISION = {"_time": 1000000, "_ingest_time": 1000000000}


def _instants(docs: List[_Doc], name: str) -> List[float]:
    """The value column of a datetime field: nanoseconds since the epoch, as floats, cut
    to the precision of the column."""
    step = _COLUMN_PRECISION[name]
    out = []
    for doc in docs:
        moment = doc.datetime(name)
        if moment is not None:
            out.append(float(moment - moment % step))
    return out


def _agg_metric(what: str) -> Callable[[Any, List[Tuple[str, Aggregation]]], Aggregation]:
    def build(params: Any, subs: List[Tuple[str, Aggregation]]) -> Aggregation:
        name = _params(params, what, ("field",))["field"]
        kind = _kind(name)
        if kind == _DATETIME and what in ("min", "max", "stats"):
            # Measured: `min`, `max` and `stats` on `_time` answer in nanoseconds.
            values = _instants  # type: Callable[[List[_Doc], str], List[Any]]
        elif kind == _DYNAMIC:
            values = _numbers
        else:
            raise _bad("%s on %s: only dynamic fields, and min, max and stats on a datetime "
                       "field, are supported" % (what, name))
        if what == "stats":
            return lambda docs, budget: _stats_of(values(docs, name))
        return lambda docs, budget: {"value": _stats_of(values(docs, name))[what]}

    return build


def _agg_cardinality(params: Any, subs: List[Tuple[str, Aggregation]]) -> Aggregation:
    name = _params(params, "cardinality", ("field",))["field"]
    kind = _kind(name)
    if kind not in (_DYNAMIC, _RAW_FAST):
        raise _bad("cardinality on %s, which has no value column" % name)

    def run(docs: List[_Doc], budget: List[int]) -> Dict[str, Any]:
        seen = set()
        for doc in docs:
            for value in (doc.raw_values(name) if kind == _RAW_FAST else doc.column(name)):
                seen.add(_bucket_key(value))
        return {"value": float(len(seen))}  # exact here; an estimate in the real engine

    return run


def _percentile(values: List[Any], percent: float) -> float:
    """Linear interpolation between the closest ranks, like `run_stages`. The real engine
    returns an estimate instead."""
    rank = min(max(percent, 0.0), 100.0) / 100.0 * (len(values) - 1)
    low = int(rank)
    if low + 1 >= len(values):
        return float(values[-1])
    try:
        return float(values[low] + (values[low + 1] - values[low]) * (rank - low))
    except OverflowError:
        # Two whole numbers further apart than a float holds: weigh them as floats.
        part = rank - low
        return float(values[low]) * (1.0 - part) + float(values[low + 1]) * part


def _agg_percentiles(params: Any, subs: List[Tuple[str, Aggregation]]) -> Aggregation:
    name = _metric_field(params, "percentiles", ("field", "percents"))
    percents = params.get("percents", list(DEFAULT_PERCENTS))
    if not isinstance(percents, list) or not percents \
            or not all(_is_number(p) and 0 <= p <= 100 for p in percents):
        raise _bad("percents must be a list of numbers from 0 to 100, got %r" % (percents,))

    def run(docs: List[_Doc], budget: List[int]) -> Dict[str, Any]:
        values = sorted(_numbers(docs, name))
        out = {}
        for percent in percents:
            out[repr(float(percent))] = _percentile(values, float(percent)) if values else None
        return {"values": out}

    return run


_BUCKET_AGGS = {"terms": _agg_terms, "date_histogram": _agg_date_histogram}
_AGG_TYPES = dict(_BUCKET_AGGS)
_AGG_TYPES.update({
    "sum": _agg_metric("sum"), "avg": _agg_metric("avg"), "min": _agg_metric("min"),
    "max": _agg_metric("max"), "stats": _agg_metric("stats"),
    "cardinality": _agg_cardinality, "percentiles": _agg_percentiles,
})


def _compile_aggs(spec: Any) -> List[Tuple[str, Aggregation]]:
    if not isinstance(spec, dict):
        raise _bad("aggs must be an object")
    out = []
    for name, body in spec.items():
        if not isinstance(body, dict):
            raise _bad("aggregation %r must be an object" % (name,))
        kinds = [key for key in body if key not in ("aggs", "aggregations")]
        if len(kinds) != 1 or kinds[0] not in _AGG_TYPES:
            raise _bad("aggregation %r: unsupported or missing type in %r" % (name, sorted(body)))
        nested = body.get("aggs", body.get("aggregations"))
        if nested is not None and kinds[0] not in _BUCKET_AGGS:
            raise _bad("aggregation %r: a metric takes no sub-aggregations" % (name,))
        out.append((name, _AGG_TYPES[kinds[0]](body[kinds[0]], _compile_aggs(nested or {}))))
    return out


def _check_agg_columns(spec: Any, caps: IndexCaps) -> None:
    """Refuse an aggregation on a field the index profile keeps no value column for."""
    if not isinstance(spec, dict):
        return
    for body in spec.values():
        if not isinstance(body, dict):
            continue
        for key, inner in body.items():
            if key in ("aggs", "aggregations"):
                _check_agg_columns(inner, caps)
            elif isinstance(inner, dict):
                name = inner.get("field")
                if isinstance(name, str) and _kind(name) == _DYNAMIC and not has_column(caps, name):
                    raise _bad("%s on %s: the %s profile keeps no value column for this field"
                               % (key, name, caps.profile))


# --------------------------------------------------------------------------- the engine

_BODY_KEYS = ("query", "size", "sort", "search_after", "aggs", "aggregations", "track_total_hits")


def _sort_keys(sort: Any) -> List[Tuple[str, str]]:
    """`[(field, order)]` for a sort on `_time`, optionally with `_shard_doc` (or `_doc`)
    as the tie-breaker. Nothing else is supported; sorting on `_id` is HTTP 400."""
    keys = []
    for item in (sort if isinstance(sort, list) else [sort]):
        if isinstance(item, str):
            name, spec = item, "asc"  # type: Any, Any
        elif isinstance(item, dict) and len(item) == 1:
            name, spec = next(iter(item.items()))
        else:
            raise _bad("unsupported sort %r" % (sort,))
        if isinstance(spec, dict) and set(spec) <= set(["order"]):
            spec = spec.get("order", "asc")
        if spec not in ("asc", "desc"):
            raise _bad("unsupported sort %r" % (sort,))
        keys.append((name, spec))
    names = [name for name, _ in keys]
    if names == ["_time"] or (len(names) == 2 and names[0] == "_time"
                              and names[1] in ("_shard_doc", "_doc")):
        return keys
    raise _bad("only a sort on _time, with _shard_doc as the tie-breaker, is supported, "
               "got %r" % (sort,))


def _shard_doc(doc: _Doc) -> str:
    return "%s:%08x" % (doc.index, doc.seq)


class SearchPlan(object):
    """One search body, checked and compiled: what `plan_search` returns. `matcher` says
    whether a document matches the query (the time range of the call included), `size` is
    the number of hits asked for, `keys` the sort, `aggs` the compiled aggregations,
    `after` the `search_after` value and `counted` the body's `track_total_hits`."""

    __slots__ = ("query", "matcher", "size", "keys", "aggs", "after", "counted")

    def __init__(self, query: Any, matcher: Matcher, size: int,
                 keys: Optional[List[Tuple[str, str]]], aggs: List[Tuple[str, Aggregation]],
                 after: Any, counted: Any) -> None:
        self.query = query
        self.matcher = matcher
        self.size = size
        self.keys = keys
        self.aggs = aggs
        self.after = after
        self.counted = counted


def plan_search(body: Any, start: Optional[int] = None, end: Optional[int] = None,
                whole: Optional[Callable[[str], bool]] = None,
                check: Optional[Callable[[Any, Dict[str, Any]], None]] = None) -> SearchPlan:
    """Check a search body as the engine does and compile it. `whole` is the fake's
    `integer_columns` switch for this search; `check(query, body)` runs after the query
    compiled and before the rest of the body is looked at (the place of the profile
    checks). Raises EngineError with status 400 for a body the engine refuses."""
    if not isinstance(body, dict):
        raise _bad("the search body must be an object")
    unknown = set(body) - set(_BODY_KEYS)
    if unknown:
        raise _bad("unsupported search body keys %r" % (sorted(unknown),))
    if "aggs" in body and "aggregations" in body:
        raise _bad("give aggs or aggregations, not both")
    body = with_time_range(body, start, end)
    query = body["query"] if "query" in body else {"match_all": {}}
    global _whole_columns
    _whole_columns = whole
    try:
        matcher = _compile_query(query)
    finally:
        _whole_columns = None
    if check is not None:
        check(query, body)
    size = body.get("size", DEFAULT_SIZE)
    if isinstance(size, bool) or not isinstance(size, int) or size < 0 or size > MAX_PAGE:
        raise _bad("size must be an integer from 0 to %d, got %r" % (MAX_PAGE, size))
    if not isinstance(body.get("track_total_hits", True), bool):
        raise _bad("track_total_hits must be a boolean")
    keys = _sort_keys(body["sort"]) if "sort" in body else None
    aggs = _compile_aggs(body.get("aggs", body.get("aggregations", {})))
    after = body.get("search_after")
    if after is not None:
        if keys is None:
            raise _bad("search_after needs a sort")
        if not isinstance(after, list) or len(after) != len(keys) \
                or isinstance(after[0], bool) or not isinstance(after[0], int) \
                or (len(after) == 2 and not (isinstance(after[1], str) and ":" in after[1])):
            raise _bad("search_after must be the sort array of a hit, got %r" % (after,))
    return SearchPlan(query, matcher, size, keys, aggs, after, body.get("track_total_hits"))


def compile_query(query: Any, whole: Optional[Callable[[str], bool]] = None) -> Matcher:
    """The matcher of one query, compiled as `plan_search` compiles the query of a
    body. Raises EngineError with status 400 for a query the engine refuses."""
    global _whole_columns
    _whole_columns = whole
    try:
        return _compile_query(query)
    finally:
        _whole_columns = None


def after_mark(plan: SearchPlan) -> Optional[Tuple[str, int]]:
    """The `(index, seq)` a two-key `search_after` names, or None."""
    if plan.after is None or len(plan.keys or ()) != 2:
        return None
    index, _, number = plan.after[1].rpartition(":")
    try:
        return (index, int(number, 16))
    except ValueError:
        raise _bad("search_after: %r is not a _shard_doc value" % (plan.after[1],))


def page_of(plan: SearchPlan, matched: List[Any]) -> List[Any]:
    """The documents of `matched` in the order the body asks for, from `search_after` on.
    Not cut to `size`."""
    keys, after = plan.keys, plan.after
    if keys is None:
        return sorted(matched, key=lambda doc: -doc.seq)
    time_desc = keys[0][1] == "desc"
    tie_desc = keys[-1][1] == "desc"
    page = sorted(matched, key=lambda doc: (doc.index, doc.seq), reverse=tie_desc)
    page.sort(key=lambda doc: doc.time_ns // 1000000, reverse=time_desc)
    if after is not None:
        mark = after_mark(plan)

        def beyond(doc: Any) -> bool:
            millis = doc.time_ns // 1000000
            if millis != after[0]:
                return millis < after[0] if time_desc else millis > after[0]
            if mark is None:
                return False  # one sort key: the rest of a tie is skipped
            tie = (doc.index, doc.seq)
            return tie < mark if tie_desc else tie > mark

        page = [doc for doc in page if beyond(doc)]
    return page


def respond(plan: SearchPlan, matched: List[Any], lazy_totals: bool = False,
            total: Optional[int] = None, page: Optional[List[Any]] = None,
            aggregated: Optional[List[Any]] = None,
            aggregations: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """The Elasticsearch-style answer for the documents that matched. A caller that
    found the page another way gives `page` (in order, at most `size` documents are
    used) and the number of matches as `total`; `aggregated` are the documents the
    aggregations run over when they are not `matched` itself, and `aggregations` is
    their result when the caller has worked it out already."""
    count = len(matched) if total is None else total
    response: Dict[str, Any] = {
        "took": 1,
        "timed_out": False,
        "_shards": {"total": 1, "successful": 1, "skipped": 0, "failed": 0},
        "hits": {"total": {"value": count, "relation": "eq"}, "max_score": None,
                 "hits": []},
    }
    keys = plan.keys
    if plan.size:
        if page is None:
            page = page_of(plan, matched)
        hits = []
        for doc in page[:plan.size]:
            hit: Dict[str, Any] = {"_index": INDEX_PREFIX + doc.index, "_score": None,
                                   "_source": dict(doc.source)}
            if keys is not None:
                hit["sort"] = [doc.time_ns // 1000000]
                if len(keys) == 2:
                    hit["sort"].append(_shard_doc(doc))
            hits.append(hit)
        response["hits"]["hits"] = hits
        if lazy_totals and plan.counted is not True:
            response["hits"]["total"] = {"value": len(hits), "relation": "gte"}
    if plan.aggs and aggregations is not None:
        response["aggregations"] = aggregations
    elif plan.aggs:
        budget = [0]
        docs = matched if aggregated is None else aggregated
        response["aggregations"] = dict((name, run(docs, budget)) for name, run in plan.aggs)
    return response


class FakeEngine(object):
    """Indexes held in memory. See the module docstring."""

    def __init__(self) -> None:
        self._indexes: Dict[str, List[_Doc]] = {}
        self._caps: Dict[str, IndexCaps] = {}
        #: What `index_uid` answers for each index: made when the index is first asked
        #: about, forgotten when it is deleted.
        self._uids: Dict[str, str] = {}
        #: What `index_origins` answers for each index that was told: forgotten when
        #: the index is deleted.
        self._origins: Dict[str, List[Dict[str, Any]]] = {}
        self._seq = 0
        #: True models how Quickwit 0.9.3 reads a fractional `range` bound on a column of
        #: whole numbers. Off by default: the fake then compares numbers exactly.
        self.integer_columns = False
        #: True models the hit count of a search without `track_total_hits: true`: a lower
        #: bound (here the number of hits returned). Off by default: the count is exact.
        self.lazy_totals = False
        #: Every `field_types` call as `(indexes, fields, start, end)`.
        self.kind_calls: List[Tuple[List[str], Optional[List[str]], Optional[int], Optional[int]]] = []
        self._whole: Dict[Tuple[Any, ...], bool] = {}
        #: Every search as `(indexes, body, start, end)`, for tests that check what was sent.
        self.calls: List[Tuple[List[str], Dict[str, Any], Optional[int], Optional[int]]] = []

    # -- writing -----------------------------------------------------------------

    @staticmethod
    def _check_name(name: Any) -> str:
        if not isinstance(name, str) or not INDEX_NAME.match(name):
            raise EngineError("invalid index name %r: use lowercase letters, digits and hyphens"
                              % (name,))
        return name

    def _store(self, name: str, events: Iterable[Dict[str, Any]], strict: bool) -> Dict[str, int]:
        docs = self._indexes.setdefault(self._check_name(name), [])
        long_paths = getattr(self._caps.get(name, PROFILES[DEFAULT_PROFILE]), "long_paths", True)
        totals = {"ingested": 0, "rejected": 0}
        for event in events:
            if not isinstance(event, dict) or _nanos(event.get("_time")) is None:
                if strict:
                    raise EngineError("fake engine: an event needs `_time` as an RFC 3339 "
                                      "string, got %r" % (event,), status=400)
                totals["rejected"] += 1
                continue
            self._seq += 1
            docs.append(_Doc(event, self._seq, name, long_paths))
            totals["ingested"] += 1
        return totals

    def add(self, index: str, events: Iterable[Dict[str, Any]]) -> int:
        """Add events to an index (created when missing). Events without `_all` get it
        built with `trailgrep.core.flatten.all_values`. Returns how many were added."""
        return self._store(index, events, strict=True)["ingested"]

    def ingest(self, name: str, events: Iterable[Dict[str, Any]], commit: str = "auto",
               retries: int = 60) -> Dict[str, int]:
        """Like `QuickwitEngine.ingest`. An event without a valid `_time` is rejected."""
        if commit not in ("auto", "wait_for", "force"):
            raise EngineError("commit must be auto, wait_for or force")
        return self._store(name, events, strict=False)

    def create_index(self, name: str, commit_timeout_secs: int = 10,
                     retention_days: Optional[int] = None, exist_ok: bool = True,
                     profile: Optional[str] = None) -> None:
        caps = caps_for(profile)
        if self._check_name(name) in self._indexes:
            if not exist_ok:
                raise EngineError("index %r already exists" % (name,), status=400)
            return
        self._indexes[name] = []
        self._caps[name] = caps

    def index_caps(self, name: str) -> IndexCaps:
        """The profile the index was created with; `full` when `add` or `ingest` made it."""
        if self._check_name(name) not in self._indexes:
            raise EngineError("index %r not found" % (INDEX_PREFIX + name,), status=404)
        return self._caps.get(name, PROFILES[DEFAULT_PROFILE])

    def index_exists(self, name: str) -> bool:
        return self._check_name(name) in self._indexes

    def index_uid(self, name: str) -> Optional[str]:
        """A text of its own for every creation of the index: another one after the
        index was deleted and created again, and in another `FakeEngine`."""
        if self._check_name(name) not in self._indexes:
            raise EngineError("index %r not found" % (INDEX_PREFIX + name,), status=404)
        return self._uids.setdefault(name, uuid.uuid4().hex)

    def index_origins(self, name: str) -> List[Dict[str, Any]]:
        """The indexes this one is a copy of, nearest first, as `set_index_origins`
        was told; empty for an index that was not copied."""
        if self._check_name(name) not in self._indexes:
            raise EngineError("index %r not found" % (INDEX_PREFIX + name,), status=404)
        return [dict(entry) for entry in self._origins.get(name, [])]

    def set_index_origins(self, name: str, origins: List[Dict[str, Any]]) -> None:
        """Remember which indexes this one is a copy of."""
        kept = checked_origins(origins)
        if self._check_name(name) not in self._indexes:
            raise EngineError("index %r not found" % (INDEX_PREFIX + name,), status=404)
        self._origins[name] = kept

    def set_caps(self, name: str, caps: IndexCaps) -> None:
        """Give an empty index other capabilities, for example `long_paths=False` for an
        index made before `_long` existed. Only the fake has this."""
        if self._indexes.get(self._check_name(name)) != []:
            raise EngineError("set_caps needs an existing, empty index, not %r" % (name,))
        self._caps[name] = caps

    def delete_index(self, name: str, missing_ok: bool = True) -> None:
        if self._check_name(name) not in self._indexes:
            if not missing_ok:
                raise EngineError("index %r not found" % (name,), status=404)
            return
        del self._indexes[name]
        self._caps.pop(name, None)
        self._uids.pop(name, None)
        self._origins.pop(name, None)

    def health(self) -> bool:
        return True

    def events(self, name: str) -> List[Dict[str, Any]]:
        """The stored events of an index, in the order they were added (for tests). They
        are what a search returns: see `stored_event`."""
        return [doc.source for doc in self._indexes.get(name, [])]

    # -- Engine protocol ---------------------------------------------------------

    def list_indexes(self) -> List[str]:
        return sorted(self._indexes)

    def field_types(self, indexes: List[str], fields: Optional[Iterable[str]] = None,
                    start: Optional[int] = None, end: Optional[int] = None) -> Dict[str, Any]:
        """Like `QuickwitEngine.field_types`: `{field: frozenset of FIELD_KINDS}` for the
        events of `[start, end)`. `fields` may hold `*` wildcards; None asks for every
        field. A field without a value in range is absent.

        ASSUMED: a string of 255 bytes or more, which is in no value column, adds no kind."""
        wanted = sorted(set(fields)) if fields is not None else []
        self.kind_calls.append((list(indexes or []), wanted or None, start, end))
        patterns = [re.compile(".*".join(re.escape(piece) for piece in name.split("*")) + r"\Z",
                               re.DOTALL) for name in wanted]
        low = None if start is None else int(start) * 1000000000
        high = None if end is None else int(end) * 1000000000
        found: Dict[str, set] = {}
        for name in indexes or []:
            if self._check_name(name) not in self._indexes:
                raise EngineError("index %r not found" % (INDEX_PREFIX + name,), status=404)
            caps = self.index_caps(name)
            for doc in self._indexes[name]:
                if (low is not None and doc.time_ns < low) or \
                        (high is not None and doc.time_ns >= high):
                    continue
                for field, leaves in doc.leaves.items():
                    kind = _kind(field)
                    if kind == _ALL or (patterns and not any(p.match(field) for p in patterns)):
                        continue
                    if kind == _DYNAMIC and not has_column(caps, field):
                        continue  # nothing in the index says what such a field holds
                    kinds = found.setdefault(field, set())
                    if kind == _DATETIME:
                        kinds.add("date")
                    elif kind != _DYNAMIC:
                        kinds.add("text")
                    else:
                        for leaf in leaves:
                            if not (isinstance(leaf, str) and is_long_value(leaf)):
                                kinds.add(_value_kind(leaf))
        return dict((field, frozenset(kinds)) for field, kinds in found.items() if kinds)

    def search(self, indexes: List[str], body: Dict[str, Any],
               start: Optional[int] = None, end: Optional[int] = None) -> Dict[str, Any]:
        self.calls.append((list(indexes or []), body, start, end))
        if not indexes:
            raise EngineError("no index to search")
        docs: List[_Doc] = []
        for name in indexes:
            if self._check_name(name) not in self._indexes:
                raise EngineError("index %r not found" % (INDEX_PREFIX + name,), status=404)
            docs.extend(self._indexes[name])
        whole = None
        if self.integer_columns:
            known = self._whole
            scope = (tuple(indexes), len(docs))

            def whole(name: str) -> bool:
                key = scope + (name,)
                if key not in known:
                    known[key] = not any(isinstance(leaf, float) for doc in docs
                                         for leaf in doc.leaves.get(name, ()))
                return known[key]

        def check(query: Any, body: Dict[str, Any]) -> None:
            caps = weakest_caps(self.index_caps(name) for name in indexes)
            if not (caps.field_tokens and caps.all_positions
                    and getattr(caps, "long_paths", True)) or caps.columns is not None:
                _check_profile(query, caps)
            if caps.columns is not None:
                _check_agg_columns(body.get("aggs", body.get("aggregations", {})), caps)

        plan = plan_search(body, start, end, whole, check)
        matched = [doc for doc in docs if plan.matcher(doc)]
        return respond(plan, matched, self.lazy_totals)

    # -- data lifecycle: retention and delete tasks --------------------------------
    # The fake's model of what was measured on Quickwit 0.9.3. Events live in splits. A
    # delete task covers the splits that exist when it is made, and nothing happens to
    # the events until `mature()` is called, which stands for the hours the engine
    # waits before it rewrites a split. A split made later starts with the opstamp of
    # the newest task, so that task never reaches its events.

    def _life(self, name: str) -> Dict[str, Any]:
        if self._check_name(name) not in self._indexes:
            raise EngineError("index %r not found" % (INDEX_PREFIX + name,), status=404)
        states = self.__dict__.setdefault("_lifecycle", {})
        docs = self._indexes[name]
        state = states.get(name)
        if state is None or state["docs"] is not docs:  # a new index under an old name
            state = states[name] = {"docs": docs, "splits": [], "tasks": [], "opstamp": 0,
                                    "sealed": 0, "retention": None}
        return state

    def _tick_clock(self) -> int:
        self.__dict__["_life_clock"] = self.__dict__.get("_life_clock", 1700000000) + 1
        return self.__dict__["_life_clock"]

    def _seal(self, name: str) -> Dict[str, Any]:
        """Put the events that are in no split yet into a new one."""
        state = self._life(name)
        fresh = [doc.seq for doc in state["docs"] if doc.seq > state["sealed"]]
        if fresh:
            state["splits"].append({
                "split_id": "split-%s-%d" % (name, len(state["splits"]) + 1),
                "state": "Published", "delete_opstamp": state["opstamp"],
                "create_timestamp": self._tick_clock(), "first": min(fresh), "last": max(fresh)})
            state["sealed"] = max(fresh)
        return state

    def retention(self, name: str) -> Optional[int]:
        """Days the index keeps events, as `set_retention` left it; None for ever. The
        fake never removes an event because of its age."""
        return self._life(name)["retention"]

    def set_retention(self, name: str, days: Optional[int]) -> Optional[int]:
        if days is not None and (isinstance(days, bool) or not isinstance(days, int) or days < 1):
            raise EngineError("retention must be a whole number of days, 1 or more")
        self._life(name)["retention"] = days
        return days

    def delete_matching(self, name: str, query: str, start: Optional[int] = None,
                        end: Optional[int] = None) -> Dict[str, Any]:
        """Like `QuickwitEngine.delete_matching`: queue a delete task. No event is
        removed until `mature()`. As in Quickwit 0.9.3, `start` and `end` pick the splits
        the task is applied to and nothing more: see `mature`."""
        matcher = _compile_query(parse_query_text(query))
        state = self._seal(name)
        state["opstamp"] += 1
        task = {"opstamp": state["opstamp"], "create_timestamp": self._tick_clock(),
                "query": query, "start": start, "end": end, "matcher": matcher}
        state["tasks"].append(task)
        return {"opstamp": task["opstamp"], "create_timestamp": task["create_timestamp"]}

    def delete_tasks(self, name: str) -> List[Dict[str, Any]]:
        return [{"opstamp": task["opstamp"], "create_timestamp": task["create_timestamp"],
                 "query": task["query"]} for task in self._life(name)["tasks"]]

    def splits(self, name: str) -> List[Dict[str, Any]]:
        state = self._seal(name)
        found = []
        for split in state["splits"]:
            held = sum(1 for doc in state["docs"] if split["first"] <= doc.seq <= split["last"])
            if held:
                found.append({"split_id": split["split_id"], "state": split["state"],
                              "delete_opstamp": split["delete_opstamp"],
                              "create_timestamp": split["create_timestamp"], "num_docs": held})
        return found

    def mature(self, name: Optional[str] = None) -> int:
        """Let the engine apply its delete tasks, as it does once splits are mature: every
        split gets the tasks it has not had. Returns how many events were removed. Only
        the fake has this.

        The time range of a task picks splits, not events (Quickwit 0.9.3, issue 7201,
        reported and not confirmed by a maintainer): a split is rewritten when the times
        of its events overlap `[start, end)`, and then every event in it that matches
        the query goes, whatever its time. A caller that means a time range writes it
        into the query."""
        removed = 0
        for index in [name] if name is not None else sorted(self._indexes):
            state = self._seal(index)
            gone = set()
            for split in state["splits"]:
                tasks = [task for task in state["tasks"]
                         if task["opstamp"] > split["delete_opstamp"]]
                held = [doc for doc in state["docs"] if split["first"] <= doc.seq <= split["last"]]
                times = [doc.time_ns for doc in held if doc.time_ns is not None]
                for task in tasks if times else []:
                    low, high = task["start"], task["end"]
                    if low is not None and max(times) < int(low) * 1000000000:
                        continue
                    if high is not None and min(times) >= int(high) * 1000000000:
                        continue
                    gone.update(doc.seq for doc in held if task["matcher"](doc))
                split["delete_opstamp"] = state["opstamp"]
            if gone:
                state["docs"][:] = [doc for doc in state["docs"] if doc.seq not in gone]
                removed += len(gone)
        return removed

    def count_delete_query(self, name: str, query: str, start: Optional[int] = None,
                           end: Optional[int] = None, within: Any = None) -> int:
        """Like `QuickwitEngine.count_delete_query`."""
        asked = parse_query_text(query)
        if within is not None:
            asked = {"bool": {"filter": [within, asked]}}
        found = self.search([name], {"size": 0, "track_total_hits": True, "query": asked},
                            start, end)
        return exact_total(found)

    def commit_timeout(self, name: str) -> float:
        """Like `QuickwitEngine.commit_timeout`. The fake makes events searchable at
        once; a test sets what the index is said to have with `set_commit_timeout`."""
        if self._check_name(name) not in self._indexes:
            raise EngineError("index %r does not exist" % (name,), status=404)
        return float(self.__dict__.setdefault("_commit_timeouts", {}).get(name, 10.0))

    def set_commit_timeout(self, name: str, seconds: float) -> None:
        self.__dict__.setdefault("_commit_timeouts", {})[name] = float(seconds)


# ----------------------------------------------------------------- the engine's query text
# The part of Quickwit's query language that delete tasks are written in here:
#
#     *                       every event
#     field:"some tokens"     the tokens, in order, in one value of the field
#     field:[low TO high]     a value between the bounds; { } leave a bound out, * is open;
#                             on `_time` and `_ingest_time` a whole number is epoch seconds
#     field:*                 the field has a value
#     a AND b, a OR b, NOT a, ( ... )
#
# A backslash keeps the next character of a field name or a bound as it is.

_TEXT_STOP = set(" \t\n\r()[]{}\":")


def parse_query_text(text: Any) -> Dict[str, Any]:
    """The query DSL for a query in the engine's own language (see above). Raises
    EngineError (400) for anything else, as the engine refuses what it cannot parse."""
    if not isinstance(text, str) or not text.strip():
        raise _bad("a delete query must be text")
    parser = _TextParser(text)
    query = parser.either()
    parser.space()
    if parser.at < len(text):
        raise _bad("query text: unexpected %r at character %d" % (text[parser.at], parser.at + 1))
    return query


def _text_instant(bound: Optional[str]) -> Optional[str]:
    """A bound of a datetime field in query text: epoch seconds become RFC 3339."""
    if bound is None or not _INT.match(bound):
        return bound
    seconds = int(bound)
    if not -62135596800 <= seconds <= 253402300799:
        raise _bad("query text: %s is not a time in epoch seconds" % bound)
    return (_EPOCH + datetime.timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


class _TextParser(object):
    def __init__(self, text: str) -> None:
        self.text = text
        self.at = 0

    def space(self) -> None:
        while self.at < len(self.text) and self.text[self.at].isspace():
            self.at += 1

    def keyword(self, word: str) -> bool:
        self.space()
        end = self.at + len(word)
        if self.text[self.at:end] == word and (end == len(self.text)
                                               or self.text[end] in " \t\n\r("):
            self.at = end
            return True
        return False

    def either(self) -> Dict[str, Any]:
        parts = [self.both()]
        while self.keyword("OR"):
            parts.append(self.both())
        return parts[0] if len(parts) == 1 else \
            {"bool": {"should": parts, "minimum_should_match": 1}}

    def both(self) -> Dict[str, Any]:
        wanted, unwanted = [], []
        while True:
            negative, part = self.negated()
            (unwanted if negative else wanted).append(part)
            if not self.keyword("AND"):
                break
        if not unwanted:
            return wanted[0] if len(wanted) == 1 else {"bool": {"must": wanted}}
        if not wanted:
            raise _bad("query text: a query of NOT clauses alone matches nothing; start it "
                       "with * AND")
        return {"bool": {"must": wanted, "must_not": unwanted}}

    def negated(self) -> Tuple[bool, Dict[str, Any]]:
        if self.keyword("NOT"):
            negative, part = self.negated()
            if negative:
                raise _bad("query text: NOT NOT is not supported")
            return True, part
        return False, self.atom()

    def word(self, what: str) -> str:
        out = []
        while self.at < len(self.text):
            char = self.text[self.at]
            if char == "\\" and self.at + 1 < len(self.text):
                out.append(self.text[self.at + 1])
                self.at += 2
            elif char in _TEXT_STOP:
                break
            else:
                out.append(char)
                self.at += 1
        if not out:
            raise _bad("query text: %s expected at character %d" % (what, self.at + 1))
        return "".join(out)

    def atom(self) -> Dict[str, Any]:
        self.space()
        if self.at >= len(self.text):
            raise _bad("query text: it ends where a clause should be")
        char = self.text[self.at]
        if char == "(":
            self.at += 1
            inner = self.either()
            self.space()
            if self.text[self.at:self.at + 1] != ")":
                raise _bad("query text: a ( is not closed")
            self.at += 1
            return inner
        if char == "*" and self.text[self.at + 1:self.at + 2] != ":":
            self.at += 1
            return {"match_all": {}}
        name = self.word("a field name")
        if self.text[self.at:self.at + 1] != ":":
            raise _bad("query text: every clause must name its field (%r has none)" % name)
        self.at += 1
        char = self.text[self.at:self.at + 1]
        if char == "*":
            self.at += 1
            return {"exists": {"field": name}}
        if char == '"':
            end = self.at + 1
            out = []
            while end < len(self.text) and self.text[end] != '"':
                if self.text[end] == "\\" and end + 1 < len(self.text):
                    end += 1
                out.append(self.text[end])
                end += 1
            if end >= len(self.text):
                raise _bad("query text: a quote is not closed")
            self.at = end + 1
            return {"match_phrase": {name: "".join(out)}}
        if char in ("[", "{"):
            low_key = "gte" if char == "[" else "gt"
            self.at += 1
            self.space()
            low = self.bound()
            if not self.keyword("TO"):
                raise _bad("query text: a range is written [low TO high]")
            self.space()
            high = self.bound()
            self.space()
            close = self.text[self.at:self.at + 1]
            if close not in ("]", "}"):
                raise _bad("query text: a range is not closed")
            self.at += 1
            if _kind(name) == _DATETIME:
                # ASSUMED from issue 7201, where `ts:[* TO 1706745600]` on the timestamp
                # field is reported to work: a whole number is epoch seconds.
                low, high = _text_instant(low), _text_instant(high)
            bounds = {}
            if low is not None:
                bounds[low_key] = low
            if high is not None:
                bounds["lte" if close == "]" else "lt"] = high
            return {"range": {name: bounds}} if bounds else {"exists": {"field": name}}
        raise _bad("query text: after %s: write a quoted phrase, a range or *" % name)

    def bound(self) -> Optional[str]:
        if self.text[self.at:self.at + 1] == "*":
            self.at += 1
            return None
        return self.word("a range bound")
