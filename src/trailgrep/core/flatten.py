"""Flatten nested events into `path -> leaves`. See docs/spec/event-model.md, section 2."""

from __future__ import annotations

import re
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple, Union

from .tokenize import chunk_long_tokens

Leaf = Union[str, int, float, bool]

ALL_FIELD = "_all"
RESERVED = ("_time", "_type", "_id", "_file", "_ingest_time", ALL_FIELD)
# Optional reserved field: the paths of fields that hold a string of LONG_VALUE_BYTES
# bytes or more. The engine keeps no value column and no token for such a string, so
# without this list `exists`, comparisons and group-by would silently pass it over.
LONG_FIELD = "_long"
LONG_VALUE_BYTES = 255
# Bookkeeping fields that a bare search term does not look at.
NOT_IN_ALL = frozenset(("_time", "_id", "_file", "_ingest_time", LONG_FIELD))
# Top-level keys the walk over an event treats apart: the above, `_all` and the empty key.
_SPECIAL_KEYS = NOT_IN_ALL | frozenset((ALL_FIELD, ""))
# The strings the engine stores as a date value (measured on Quickwit 0.9.3, see
# `trailgrep.engine.fake.DATE_FORM`, which this repeats): a date, one character, a time
# with seconds, an optional fraction, and `Z`, `z` or an offset written with a colon.
_DATE_FORM = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})[\x00-\x7f]([0-9]{2}):([0-9]{2}):([0-9]{2})"
    r"(?:\.([0-9]+))?(?:[Zz]|([+-])([0-9]{2}):([0-9]{2}))\Z", re.DOTALL)
_MONTH_DAYS = (31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)
_I64 = 2 ** 63
# A token of ASCII text that is over 200 bytes, the size `chunk_long_tokens` cuts at.
# It is looked for only where a run of letters and digits starts: without that, text
# with many runs of some length (an encoded message of a thousand characters) is read
# once from every character of every run.
_ASCII_LONG_RUN = re.compile(r"(?<![0-9A-Za-z])[0-9A-Za-z]{201,}")


def iter_leaves(value: Any, path: str = "") -> Iterator[Tuple[str, Leaf]]:
    """Yield `(path, leaf)` for every leaf under `value`. Arrays add no path segment."""
    if isinstance(value, dict):
        for key, child in value.items():
            key = str(key)
            if not path and key == ALL_FIELD:
                continue
            child_path = key if not path else path + "." + key
            for item in iter_leaves(child, child_path):
                yield item
    elif isinstance(value, (list, tuple)):
        for child in value:
            for item in iter_leaves(child, path):
                yield item
    elif value is None:
        return
    elif isinstance(value, (str, int, float, bool)):
        if path:
            yield path, value
    else:
        if path:
            yield path, str(value)


def flatten(event: Dict[str, Any]) -> Dict[str, List[Leaf]]:
    """Return every field path with its list of leaf values."""
    out: Dict[str, List[Leaf]] = {}
    for path, leaf in iter_leaves(event):
        out.setdefault(path, []).append(leaf)
    return out


def leaf_to_str(leaf: Leaf) -> str:
    """The string form used by `=` and by token matching."""
    if isinstance(leaf, bool):
        return "true" if leaf else "false"
    if isinstance(leaf, float):
        return repr(leaf)
    return str(leaf)


def _walk_items(children: Any, add: Callable[[str], Any]) -> None:
    """Hand `add` the string form of every leaf under the children of an object or an
    array. Paths are not needed here.

    This runs for every value of every event at ingest, so the common kinds are told
    apart with `type(...) is`, one test each and no call per leaf; anything else (a
    subclass, a tuple, an object) takes the slower way in `_walk_other`, which gives
    the same answer.
    """
    for child in children:
        kind = type(child)
        if kind is str:
            if child:
                add(child)
        elif kind is dict:
            _walk_items(child.values(), add)
        elif kind is list:
            _walk_items(child, add)
        elif child is None:
            pass
        elif kind is int:
            add(str(child))
        elif kind is bool:
            add("true" if child else "false")
        elif kind is float:
            add(repr(child))
        else:
            _walk_other(child, add)


def _walk_other(value: Any, add: Callable[[str], Any]) -> None:
    """The leaves of a value that is none of the plain kinds: a subclass of one, a tuple,
    or an object that is written as its `str`."""
    if isinstance(value, str):
        if value:
            add(value)
    elif isinstance(value, dict):
        _walk_items(value.values(), add)
    elif isinstance(value, (list, tuple)):
        _walk_items(value, add)
    elif value is None:
        return
    elif isinstance(value, bool):
        add("true" if value else "false")
    elif isinstance(value, float):
        add(repr(value))
    elif isinstance(value, int):
        add(str(value))
    else:
        text = str(value)
        if text:
            add(text)


def _walk_top(event: Dict[str, Any], add: Callable[[str], Any]) -> None:
    for key, child in event.items():
        if type(key) is not str:
            key = str(key)
        if key in _SPECIAL_KEYS:
            if key == ALL_FIELD:
                continue
            if key:
                _walk_bookkeeping(child, add)
            else:
                _walk_unnamed(child, add)
            continue
        kind = type(child)
        if kind is str:
            if child:
                add(child)
        elif kind is dict:
            _walk_items(child.values(), add)
        elif kind is list:
            _walk_items(child, add)
        elif child is None:
            pass
        elif kind is int:
            add(str(child))
        elif kind is bool:
            add("true" if child else "false")
        elif kind is float:
            add(repr(child))
        else:
            _walk_other(child, add)


def _walk_bookkeeping(value: Any, add: Callable[[str], Any]) -> None:
    """Under `_time`, `_id`, `_file` or `_ingest_time` only the field's own leaves are
    skipped. These are scalars in every real event; an object there has longer paths,
    which are ordinary fields."""
    if isinstance(value, dict):
        _walk_items(value.values(), add)
    elif isinstance(value, (list, tuple)):
        for child in value:
            _walk_bookkeeping(child, add)


def _walk_unnamed(value: Any, add: Callable[[str], Any]) -> None:
    """A value under an empty key has no path yet: scalars are not leaves, and a dict is
    read as if it were the top level. This mirrors `iter_leaves`."""
    if isinstance(value, dict):
        _walk_top(value, add)
    elif isinstance(value, (list, tuple)):
        for child in value:
            _walk_unnamed(child, add)


def searchable_leaves(event: Dict[str, Any]) -> List[str]:
    """String forms of the leaves a bare term searches: every field except bookkeeping ones.

    Same result as walking `iter_leaves`, without building paths (this runs once per
    event at ingest), and after the leaves the stored spelling of every timestamp
    among them that is written another way (see `stored_date`).
    """
    out: List[str] = []
    _walk_top(event, out.append)
    extra: List[str] = []
    for text in out:
        if 20 <= len(text) <= 50 and text[4] == "-" and text[7] == "-" \
                and not _spelled_as_stored(text):
            spelled = stored_date(text)
            if spelled is not None and spelled != text:
                extra.append(spelled)
    if extra:
        # The spelling the engine stores a timestamp in, as `all_values` adds it.
        have = set(out)
        for spelled in extra:
            if spelled not in have:
                have.add(spelled)
                out.append(spelled)
    return out


def all_values(event: Dict[str, Any]) -> List[str]:
    """Build the `_all` list: one string per distinct searchable leaf, plus chunks of
    over-long tokens. Repeated values are stored once; a phrase only has to match inside
    one value, so dropping repeats changes no search result.

    A leaf of up to 50 characters that the engine stores as a date (see `stored_date`)
    is in the list twice when the two differ: as it was written, and in the UTC
    spelling the engine gives back, so that a timestamp copied from a result finds
    the event with a bare search.
    """
    return all_values_and_long(event)[0]


def all_values_and_long(event: Dict[str, Any]) -> Tuple[List[str], bool]:
    """The `_all` list of `all_values`, and whether one of its strings is a long value
    (what `has_long_value` says about the list), found in the same pass."""
    out: List[str] = []
    _walk_top(event, out.append)
    seen = dict.fromkeys(out)
    if len(seen) != len(out):
        out = list(seen)
    extra: List[str] = []
    long = False
    for text in out:
        size = len(text)
        if size <= 50:
            # A timestamp the engine stores as a date comes back, and is shown, in
            # UTC with a trimmed fraction; a search for that spelling has to find it.
            if size >= 20 and text[4] == "-" and text[7] == "-" and not _spelled_as_stored(text):
                spelled = stored_date(text)
                if spelled is not None and spelled not in seen:
                    seen[spelled] = None
                    extra.append(spelled)
            continue
        # A token is cut into chunks when it is over 200 bytes, and a value is long from
        # 255 bytes. A string of ASCII characters has as many bytes as characters, so
        # one of 200 characters or fewer needs neither test; asking is free.
        if size <= 200 and text.isascii():
            continue
        if not long and is_long_value(text):
            long = True
        if text.isascii():
            # What `chunk_long_tokens` gives for such a string, without a step per
            # character: a run of more than 200 letters and digits, 200 at a time.
            for run in _ASCII_LONG_RUN.findall(text):
                for start in range(0, len(run), 200):
                    chunk = run[start:start + 200]
                    if chunk not in seen:
                        seen[chunk] = None
                        extra.append(chunk)
            continue
        for chunk in chunk_long_tokens(text):
            if chunk not in seen:
                seen[chunk] = None
                extra.append(chunk)
    if extra:
        out.extend(extra)
    return out, long


def _spelled_as_stored(text: str) -> bool:
    """True for the commonest timestamp, `2026-12-20T10:00:00Z`: whole seconds, `T` and
    `Z`, in a year the engine keeps as it is. Such a string is either a date that is
    stored in this very spelling or (a month 13) text, so there is nothing to add for
    it and no need to read it. A leap second is left to `stored_date`."""
    return len(text) == 20 and text[19] == "Z" and text[10] == "T" and text[17] != "6" \
        and "1971" <= text[:4] <= "2261"


def stored_date(text: str) -> Optional[str]:
    """How the engine spells a string that it stores as a date, or None for text.

    A string value is a date when it is an RFC 3339 timestamp with seconds and a zone:
    `2026-12-20T15:30:00.000+05:30` is one, and comes back as `2026-12-20T10:00:00Z`,
    in UTC, with `Z`, and with the fraction cut after its last digit that is not zero.
    A time without a zone or without seconds, an offset without a colon and a date
    alone stay text. An instant outside 1677-09-21 .. 2262-04-11 does not fit the
    engine's 64-bit nanoseconds and wraps around into that range, as the engine does.
    """
    if text[-1:] == "Z" and len(text) > 21 and text[19] == "." and text[10] == "T":
        # The commonest timestamp that is not stored as written: UTC with a fraction,
        # `2026-12-20T10:00:00.120Z`. Its stored spelling is the same text with the
        # fraction trimmed, once the part up to the second is known to be a date; the
        # timestamps of a file share that part, so it is worked out once and kept.
        head = text[:19]
        whole = _WHOLE_SECONDS.get(head)
        if whole is None:
            if len(_WHOLE_SECONDS) >= 4096:
                _WHOLE_SECONDS.clear()
            # Not the last year the engine holds: a fraction can pass its last instant.
            whole = _WHOLE_SECONDS[head] = (
                head[:4] < "2262" and _stored_date(head + "Z") == head + "Z")
        if whole:
            digits = text[20:-1]
            if digits.isascii() and digits.isdigit():
                digits = digits[:9].rstrip("0")
                return head + "." + digits + "Z" if digits else head + "Z"
    return _stored_date(text)


#: `2026-12-20T10:00:00` -> whether that second, in UTC, is stored in this spelling.
_WHOLE_SECONDS: Dict[str, bool] = {}


def _stored_date(text: str) -> Optional[str]:
    match = _DATE_FORM.match(text)
    if match is None:
        return None
    year, month, day, hour, minute, second = [int(part) for part in match.groups()[:6]]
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
        # A leap second is a date only as 23:59:60 UTC; it is the minute's last instant.
        second, nanos = 59, 999999999
        if (hour * 3600 + minute * 60 - offset) % 86400 != 23 * 3600 + 59 * 60:
            return None
    # Days since 1970-01-01 in the proleptic Gregorian calendar, for any year.
    shifted = year - 1 if month <= 2 else year
    era = shifted // 400
    of_era = shifted - era * 400
    of_year = (153 * (month + (9 if month <= 2 else -3)) + 2) // 5 + day - 1
    days = era * 146097 + of_era * 365 + of_era // 4 - of_era // 100 + of_year - 719468
    total = (days * 86400 + hour * 3600 + minute * 60 + second - offset) * 1000000000 + nanos
    total = (total + _I64) % (2 * _I64) - _I64
    seconds, nanos = divmod(total, 1000000000)
    days, rest = divmod(seconds, 86400)
    # And back from days to a date.
    days += 719468
    era = days // 146097
    of_era = days - era * 146097
    year_of_era = (of_era - of_era // 1460 + of_era // 36524 - of_era // 146096) // 365
    of_year = of_era - (365 * year_of_era + year_of_era // 4 - year_of_era // 100)
    turned = (5 * of_year + 2) // 153
    day = of_year - (153 * turned + 2) // 5 + 1
    month = turned + 3 if turned < 10 else turned - 9
    year = year_of_era + era * 400 + (1 if month <= 2 else 0)
    spelled = "%04d-%02d-%02dT%02d:%02d:%02d" % (year, month, day, rest // 3600,
                                                 rest % 3600 // 60, rest % 60)
    if nanos:
        spelled += "." + ("%09d" % nanos).rstrip("0")
    return spelled + "Z"


def is_long_value(text: str) -> bool:
    """True when a string is too long for the engine's value columns (UTF-8 bytes)."""
    size = len(text)
    if size >= LONG_VALUE_BYTES:
        return True
    # A character is at most four bytes, so a shorter string cannot reach the limit.
    return size * 4 >= LONG_VALUE_BYTES and \
        len(text.encode("utf-8", "surrogatepass")) >= LONG_VALUE_BYTES


def has_long_value(values: List[str]) -> bool:
    """True when one of the strings in an `_all` list is a long value. `all_values` keeps
    every string leaf whole, so this is a cheap test before `long_value_paths`."""
    for text in values:
        if len(text) * 4 >= LONG_VALUE_BYTES and is_long_value(text):
            return True
    return False


def long_value_paths(event: Dict[str, Any]) -> List[str]:
    """The `_long` list: the path of every field that holds a string of 255 bytes or
    more, and every parent of such a path, sorted. Reserved fields are left out.

    The parents are there because `exists` on an object asks whether anything is below
    it: `exists(o)` must hold when `o.a` is the only field and its value is long.
    """
    found: Dict[str, None] = {}
    for path, leaf in iter_leaves(event):
        if type(leaf) is not str or not is_long_value(leaf):
            continue
        if path in RESERVED or path == LONG_FIELD or path.startswith(LONG_FIELD + "."):
            continue
        while path not in found:
            found[path] = None
            cut = path.rfind(".")
            if cut <= 0:
                break
            path = path[:cut]
    return sorted(found)


def rename_reserved(event: Dict[str, Any]) -> Dict[str, Any]:
    """Rename top-level source keys that start with `_` so they cannot shadow reserved ones."""
    for key in event:
        if (key if type(key) is str else str(key))[:1] == "_":
            break
    else:
        return event
    out: Dict[str, Any] = {}
    for key, value in event.items():
        key = str(key)
        out["src" + key if key.startswith("_") else key] = value
    return out
