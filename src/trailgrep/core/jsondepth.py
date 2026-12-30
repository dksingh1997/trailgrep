"""How deep JSON from outside may nest: one limit, the same on every Python.

The JSON decoder of the standard library gives up at a depth of its own with a
RecursionError, and where that is depends on the interpreter: near 950 levels on
Python 3.9, several thousand on the newer releases of 3.12, whose decoder counts its
own stack and not Python's. Code that refused a value "nested too deep" only by
catching that error accepted on one Python what it refused on another, and what it
accepted could be deeper than the steps after the decoder walk.

This module gives the limit a number: `TRAILGREP_JSON_MAX_DEPTH`, 128 unless set. A
value nested deeper is refused with `TooDeep`. That is a RecursionError, so every place
that already answers "nested too deep" for the decoder's own error answers the same for
this one, and the two cannot be told apart from outside.

Depth counts arrays and objects: `1` and `"a"` are 0 deep, `{}` is 1, `{"a": [1]}` is 2.

The check is made after decoding, so that damaged JSON is still reported as damaged.
It costs a count of the brackets in the text for the values that cannot be too deep,
which is nearly all of them (a value has at least as many opening brackets as it is
deep). For the rest the brackets of the text are looked at without its strings, which
is exact and takes a fraction of the time the decoder took; a walk over the arrays and
objects of the decoded value answers when that does not settle it.

Damaged text that nests deeper than the limit before the damage is refused as too deep
as well. A decoder that stops at fewer levels never reaches the damage and one that
goes further does, so without this the same text would be "too deep" on one Python and
"not JSON" on another.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Callable, Mapping, Optional, Tuple, Union

from . import jsonnumber

__all__ = ["DEFAULT_MAX_DEPTH", "LEAST_MAX_DEPTH", "MAX_DEPTH", "MOST_MAX_DEPTH", "TooDeep",
           "VARIABLE", "brackets", "check", "configured", "exceeds", "is_deep", "loads",
           "opened", "raw_decode", "too_deep"]

VARIABLE = "TRAILGREP_JSON_MAX_DEPTH"
DEFAULT_MAX_DEPTH = 128
#: The range of the setting. The top is well under where the decoder of Python 3.9
#: stops by itself (1,000 less the calls already on the stack), so that the limit is
#: what decides and not the interpreter.
LEAST_MAX_DEPTH = 8
MOST_MAX_DEPTH = 512

Text = Union[str, bytes, bytearray]

# The longest text that is copied to count its brackets in one pass. A longer one is
# counted in two, which needs no room of its own.
_COPIED = 4 << 20

# A string, or one bracket outside a string. Group 1 is the opening quote of a string,
# which may end where the text ends. The string part cannot fail and start again
# further on, which keeps a scan linear.
_STRUCTURE = re.compile(r'(")[^"\\]*(?:\\.[^"\\]*)*(?:"|\\?\Z)|[\[\]{}]', re.S)
# What is left of JSON text when only its brackets and the quotes of its strings are
# kept, with "{" and "}" written as "[" and "]".
_KEPT = b'[]{}"'
_DROPPED = bytes(byte for byte in range(256) if byte not in _KEPT)
_AS_ARRAYS = bytes.maketrans(b"{}", b"[]")
_QUOTED = re.compile(rb'"[^"]*"')


def configured(environ: Optional[Mapping[str, str]] = None) -> int:
    """`TRAILGREP_JSON_MAX_DEPTH` as it is read when the program starts: a whole number
    from 8 to 512, brought into that range when it is outside it; 128 when it is not
    set or is no whole number."""
    text = (os.environ if environ is None else environ).get(VARIABLE, "").strip()
    try:
        found = int(text) if text else DEFAULT_MAX_DEPTH
    except ValueError:
        found = DEFAULT_MAX_DEPTH
    return max(LEAST_MAX_DEPTH, min(found, MOST_MAX_DEPTH))


#: The deepest a JSON value from outside may nest. Read once, when the program starts.
MAX_DEPTH: int = configured()


class TooDeep(RecursionError):
    """A JSON value nested deeper than the limit. A RecursionError, which is what the
    decoder raises for a value deeper than it goes, so one `except` answers both."""


def brackets(text: Text, start: int = 0, end: Optional[int] = None) -> int:
    """How many `[` and `{` the span holds, those inside strings included: never fewer
    than the value is deep, so a count within the limit settles it without a look at
    the value. For bytes in any encoding JSON may come in (UTF-8, UTF-16, UTF-32) the
    count is never too low either, as each bracket is at least one such byte."""
    if end is None:
        end = len(text)
    whole = start == 0 and end == len(text) and end <= _COPIED
    if isinstance(text, str):
        if whole:
            # One count over a copy in which "{" is written as "[": making the copy
            # costs little, and one count is half the work of two.
            return text.replace("{", "[").count("[")
        return text.count("[", start, end) + text.count("{", start, end)
    if whole:
        return text.replace(b"{", b"[").count(b"[")
    return text.count(b"[", start, end) + text.count(b"{", start, end)


def too_deep(value: Any, limit: Optional[int] = None) -> bool:
    """Whether a decoded value nests arrays and objects deeper than `limit`.

    Level by level and without recursion, so the answer costs no stack however deep the
    value is, and it stops at the first level past the limit. A container reached more
    than once on a level is looked at once, which keeps the walk short for a value that
    shares parts (YAML anchors can build one; JSON cannot) and ends it for one that
    holds itself.
    """
    if limit is None:
        limit = MAX_DEPTH
    kind = type(value)
    if kind is not dict and kind is not list:
        return False
    level = [value]
    for _ in range(limit):
        deeper = []  # type: list
        for node in level:
            if type(node) is dict:
                deeper += [child for child in node.values()
                           if type(child) is dict or type(child) is list]
            else:
                deeper += [child for child in node
                           if type(child) is dict or type(child) is list]
        if not deeper:
            return False
        if len(deeper) > 1:
            deeper = list({id(node): node for node in deeper}.values())
        level = deeper
    return True


def opened(text: str, start: int = 0, end: Optional[int] = None) -> int:
    """The most arrays and objects that are open at one place in `text[start:end]`,
    brackets inside strings left out. Nothing is decoded. For JSON that is how deep it
    nests; for damaged JSON, with `end` where the damage is, it is how deep a decoder
    has gone when it meets the damage."""
    if end is None:
        end = len(text)
    depth = most = 0
    for found in _STRUCTURE.finditer(text, start, end):
        if found.group(1):
            continue
        if found.group() in "[{":
            depth += 1
            if depth > most:
                most = depth
        elif depth:
            depth -= 1
    return most


def _damage_is_deep(err: ValueError, limit: int, start: int = 0) -> bool:
    """Whether the text a decoder refused as damaged nests deeper than `limit` between
    `start` and the damage."""
    text = getattr(err, "doc", None)
    where = getattr(err, "pos", None)
    if type(text) is not str or type(where) is not int:
        return False
    return brackets(text, start, where) > limit and opened(text, start, where) > limit


def _refusal(limit: int) -> TooDeep:
    return TooDeep("the JSON value is nested more than %d levels deep" % (limit,))


def _by_brackets(data: bytes, limit: int) -> Optional[bool]:
    """Whether the JSON value in `data` nests deeper than `limit`, from its brackets
    alone. `data` is UTF-8 and is known to be JSON. None when this way does not settle
    it in work that stays in proportion to the text; the walk then does.

    The strings are taken out, then the innermost pairs of brackets, level by level: a
    value is as deep as the number of times that has to be done until nothing is left.
    """
    if b"\\" in data:
        # An escaped backslash, then an escaped quote: what is left of an escape cannot
        # end a string.
        data = data.replace(b"\\\\", b"").replace(b'\\"', b"")
    # A string with no bracket in it is two quotes side by side now. Taking those out
    # leaves quotes only around the brackets that strings hold.
    left = data.translate(_AS_ARRAYS, _DROPPED).replace(b'""', b"")
    if b'"' in left:
        left = _QUOTED.sub(b"", left)
        if b'"' in left:
            return None
    work = 4 * len(data)
    for _ in range(limit):
        if not left:
            return False
        work -= len(left)
        fewer = left.replace(b"[]", b"")
        if work < 0 or len(fewer) == len(left):
            return None
        left = fewer
    return bool(left)


def is_deep(text: Text, value: Any, start: int = 0, end: Optional[int] = None,
            limit: Optional[int] = None) -> bool:
    """Whether `value`, decoded from the JSON in `text[start:end]`, nests deeper than
    `limit`. Exact. Dearer than a count of the brackets, so count them first."""
    if limit is None:
        limit = MAX_DEPTH
    part = text[start:end]
    if isinstance(part, str):
        data = part.encode("utf-8", "surrogatepass")
    else:
        data = bytes(part)
        if not json.detect_encoding(data).startswith("utf-8"):
            return too_deep(value, limit)
    found = _by_brackets(data, limit)
    return too_deep(value, limit) if found is None else found


def exceeds(text: Text, start: int = 0, end: Optional[int] = None,
            limit: Optional[int] = None) -> bool:
    """Whether the JSON value in `text[start:end]` nests deeper than `limit`.

    Exact for text that is one JSON value: brackets inside strings do not count. For
    text that is not, the answer is whether it nests deeper than `limit` before the
    place where it stops being JSON.
    """
    if limit is None:
        limit = MAX_DEPTH
    if brackets(text, start, end) <= limit:
        return False
    part = text[start:end]
    if not isinstance(part, str):
        part = bytes(part)
    try:
        value = jsonnumber.loads(part)
    except RecursionError:
        return True     # deeper than the decoder goes, which is deeper than any limit here
    except UnicodeDecodeError:
        return False
    except ValueError as err:
        return _damage_is_deep(err, limit)
    return is_deep(part, value, 0, None, limit)


def check(text: Text, value: Any, start: int = 0, end: Optional[int] = None,
          limit: Optional[int] = None) -> None:
    """Raise `TooDeep` when `value`, decoded from `text[start:end]`, nests deeper than
    `limit`. The text is only counted, which is what makes the usual case cheap."""
    if limit is None:
        limit = MAX_DEPTH
    if brackets(text, start, end) > limit and is_deep(text, value, start, end, limit):
        raise _refusal(limit)


def loads(data: Text, limit: Optional[int] = None,
          decode: Callable[[Any], Any] = jsonnumber.strict_loads) -> Any:
    """`json.loads` that refuses a value nested deeper than `limit` with `TooDeep`.

    Decoded first: text that is not JSON raises what `decode` raises for it, unless it
    nests deeper than `limit` before the damage.

    No decoder here reads a whole number of more than 309 digits: a million of them
    take seconds on Python 3.9, in which no other thread runs. The usual one,
    `jsonnumber.strict_loads`, refuses such a number with `jsonnumber.TooLarge` (a
    ValueError whose words say why), which is the answer for a request. JSON that is
    data passes `jsonnumber.loads`, in which the number is null. A value that is both
    too deep and holds such a number is too deep, wherever the number stands: how far
    a decoder gets before it meets the number differs between Pythons.
    """
    if limit is None:
        limit = MAX_DEPTH
    try:
        value = decode(data)
    except jsonnumber.TooLarge:
        text = data if isinstance(data, str) else bytes(data).decode("utf-8", "replace")
        if brackets(text) > limit and opened(text) > limit:
            raise _refusal(limit) from None
        raise
    except ValueError as err:
        if _damage_is_deep(err, limit):
            raise _refusal(limit) from None
        raise
    if brackets(data) > limit and is_deep(data, value, 0, None, limit):
        raise _refusal(limit)
    return value


def raw_decode(decoder: json.JSONDecoder, text: str, position: int = 0,
               limit: Optional[int] = None) -> Tuple[Any, int]:
    """`decoder.raw_decode(text, position)` that refuses a value nested deeper than
    `limit` with `TooDeep`: the value that starts at `position` and where it ends."""
    if limit is None:
        limit = MAX_DEPTH
    try:
        value, end = decoder.raw_decode(text, position)
    except ValueError as err:
        if _damage_is_deep(err, limit, position):
            raise _refusal(limit) from None
        raise
    if brackets(text, position, end) > limit and is_deep(text, value, position, end, limit):
        raise _refusal(limit)
    return value, end
