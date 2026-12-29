"""Rows: how an event is kept in a chunk, and how a search reads it back.

A chunk holds each event in the form a search returns it (`fake.stored_event`): the
event without `_all`, its timestamps in the spelling the engine gives back. `_all` is
not kept, because it repeats every value of the event; a search works it out again
from the row (`core.flatten.all_values`). Where that would not give exactly the `_all`
the event came with, the difference is kept in the row under a key that starts with
the character U+0000, which no search ever sees:

    "\\x00x"   the entries of `_all` that the row does not give (a timestamp in the
              spelling it was written in, an `_all` that says more than the event)
    "\\x00f"   the whole `_all`, for an event whose `_all` says less than its values
    "\\x00g"   the `_long` list, when the row does not give the same one
    "\\x00l"   copies of the strings that hold U+0130, U+0131, U+017F or U+212A, with
              those characters written as the ASCII letters they stand for
    "\\x00i"   the place of the event in its object, for an event whose `_id` is the
              one ingest gives the event at that place (`core.timeutil.event_id`):
              the row then holds no `_id` (the key is there with nothing), because
              sixteen random characters per event cost more than anything else in a
              short event, and `visible` works the `_id` out again
    "\\x00o"   the place in the chunk's `origins` of the chunk the row was first
    "\\x00n"   written in, and its row number there (see `segment`): only in a chunk
              that was written again

`\\x00l` is for the row filter (`Chunk.find`), which lower-cases ASCII letters only.
Those four characters are the ones outside ASCII that are an ASCII letter when case is
ignored (the capital I with a dot and the Kelvin sign by their lower case, the dotless
i and the long s for a pattern that ignores case), so a token or a pattern made of
ASCII letters would otherwise not be found in the row's text. A key of the event
itself that starts with U+0000 is kept with two more in front.

`prepare` also gives what the indexes of a chunk are built from: the event's tokens
(with a key for every two neighbouring numbers of up to three digits, which is what
makes an IP address selective), its time, its `_type` values and the kind of value in
every field.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from ...core.flatten import (LONG_FIELD, all_values, flatten, is_long_value,
                             long_value_paths)
from ...core.timeutil import event_id
from ..fake import _Doc, _date_key, _date_nanos, _nanos, _tokens
from .segment import KIND_BITS

__all__ = ["Prepared", "prepare", "LazyDoc", "ThinDoc", "leaves_at", "visible", "row_time",
           "row_types", "pair_keys", "agg_fields", "tokens_of", "index_keys", "EXTRA_ALL",
           "FULL_ALL", "LONG_PATHS", "FOLDED", "LONG_KEY", "long_paths_of", "ROW_ORIGIN",
           "ROW_NUMBER", "ID_PLACE", "folded"]

HIDDEN = "\x00"
EXTRA_ALL = "\x00x"
FULL_ALL = "\x00f"
LONG_PATHS = "\x00g"
FOLDED = "\x00l"
ID_PLACE = "\x00i"
ROW_ORIGIN = "\x00o"
ROW_NUMBER = "\x00n"
_HIDDEN_KEYS = (EXTRA_ALL, FULL_ALL, LONG_PATHS, FOLDED, ID_PLACE, ROW_ORIGIN, ROW_NUMBER)
#: How many objects the places of the next events are remembered for, and after how
#: many events in a row whose `_id` is not the expected one an object is given up.
_ID_OBJECTS = 256
_ID_MISSES = 3
#: Before the name of a field in the index key of a `_long` value.
LONG_KEY = "_long="

#: The characters outside ASCII that are an ASCII letter when case is ignored, and what
#: `folded` writes for the two that `str.lower` leaves alone.
_FOLDABLE = re.compile("[\u0130\u0131\u017f\u212a]")
_FOLDS = {0x131: "i", 0x17f: "s"}

_TOKEN = re.compile(r"[^\W_]+")
#: The same tokens, for text that is all ASCII.
_ASCII_TOKEN = re.compile(r"[0-9a-z]+")
#: Two neighbouring tokens that are both numbers of one to three digits.
_PAIR = re.compile(r"(?<![^\W_])([0-9]{1,3})[\W_]+(?=([0-9]{1,3})(?![^\W_]))")
_SHORT_NUMBER = re.compile(r"[0-9]{1,3}\Z")
_TEXT, _DATE = KIND_BITS["text"], KIND_BITS["date"]
_INT, _FLOAT, _BOOL = KIND_BITS["int"], KIND_BITS["float"], KIND_BITS["bool"]
#: Reserved fields and the kind `field_types` reports for them.
_RESERVED_KIND = {"_time": _DATE, "_ingest_time": _DATE, "_type": _TEXT, "_id": _TEXT,
                  "_file": _TEXT, LONG_FIELD: _TEXT}
_MAX_TOKEN = 254


def folded(text: str) -> Optional[str]:
    """The copy of a string that the row filter can find ASCII letters in, or None for
    a string that needs none."""
    if text.isascii() or not _FOLDABLE.search(text):
        return None
    return text.lower().translate(_FOLDS)


def pair_keys(tokens: Sequence[Optional[str]]) -> List[str]:
    """The index keys of the neighbouring short numbers in a list of tokens: `10.0` for
    `10` followed by `0`. A phrase that holds such a pair needs its key."""
    out = []
    for at in range(len(tokens) - 1):
        first, second = tokens[at], tokens[at + 1]
        if first and second and len(first) <= 3 and len(second) <= 3 \
                and _SHORT_NUMBER.match(first) and _SHORT_NUMBER.match(second):
            out.append(first + "." + second)
    return out


def _add_tokens(text: str, into: Set[str]) -> None:
    """The tokens of one string, and its pair keys, as the index holds them."""
    if text.isascii():
        for token in _TOKEN.findall(text.lower()):
            if len(token) <= _MAX_TOKEN:
                into.add(token)
    else:
        for token in _tokens(text):
            if token is not None:
                into.add(token)
    if len(text) >= 3:
        for first, second in _PAIR.findall(text):
            into.add(first + "." + second)


#: Repeated short ASCII values can share tokenization within one chunk. The
#: cache holds references only, and never grows with an entire file or index.
_SEEN_LIMIT = 32768
_SEEN_LENGTH = 200


def _add_all_tokens(texts: List[str], into: Set[str],
                    seen: Optional[Set[str]] = None,
                    ascii_batch: Optional[List[str]] = None) -> List[str]:
    """Index each value independently. A pair must never straddle two leaves.
    Folded Unicode copies belong to each row, even when the value repeats."""
    copies = []
    for text in texts:
        if not text.isascii():
            _add_tokens(text, into)
            copy = folded(text)
            if copy is not None:
                copies.append(copy)
            continue
        if seen is not None and len(text) <= _SEEN_LENGTH:
            if text in seen:
                continue
            if len(seen) < _SEEN_LIMIT:
                seen.add(text)
        if ascii_batch is not None and "\x00" not in text:
            if text:
                ascii_batch.append(text)
            continue
        found = _ASCII_TOKEN.findall(text.lower())
        if len(text) > _MAX_TOKEN:
            # An over-long token is not indexed but still separates numbers.
            into.update(token for token in found if len(token) <= _MAX_TOKEN)
        else:
            into.update(found)
        before = None
        for token in found:
            if len(token) <= 3 and token.isdigit():
                if before is not None:
                    into.add(before + "." + token)
                before = token
            else:
                before = None
    return copies


class Prepared(object):
    """One event, ready for a chunk. `plain` says that the row holds nothing but what
    JSON has: dicts with `str` keys, lists, `str`, `int`, `float`, `bool` and None,
    each of exactly that type. Only such rows may be given to the native writer; of
    the others the Python writer says what is wrong with them.

    `text` is the JSON text of a plain row, taken while the event was read
    (`prepare(..., snapshot=True)`), or None. The row itself still holds the lists
    and dicts of the event, which belong to whoever handed the event over and may be
    changed before the chunk is written: an event that a generator gives and then
    goes on filling, say. The text is what the row was when it was found to be plain,
    so it is the text, not the row, that the native writer is given."""

    __slots__ = ("row", "time_ns", "types", "size", "plain", "text")

    def __init__(self, row: Dict[str, Any], time_ns: int, types: List[str], size: int,
                 plain: bool = False, text: Optional[bytes] = None) -> None:
        self.row = row
        self.time_ns = time_ns
        self.types = types
        self.size = size
        self.plain = plain
        self.text = text


#: A row as the native writer reads it: what `json.dumps` writes with these settings.
_AS_JSON = json.JSONEncoder(ensure_ascii=False, separators=(",", ":")).encode


def _only_str(entries: List[Any]) -> bool:
    """Is every entry a `str` and of no class of its own?"""
    for entry in entries:
        if type(entry) is not str:
            return False
    return True


def _entries(given: Any) -> List[str]:
    """The entries of an `_all` as the engine reads them: a string is one entry, and
    anything else is read item by item."""
    if isinstance(given, str):
        return [given]
    try:
        return [entry if type(entry) is str else str(entry) for entry in given]
    except TypeError:
        return [str(given)]


#: `text -> its stored spelling when the engine keeps it as a date, else None`. The
#: timestamps of neighbouring events repeat, and working one out costs a few microseconds.
_SPELLED: Dict[str, Optional[str]] = {}
#: `text of a _time or _ingest_time -> (nanoseconds, stored spelling)`.
_MOMENTS: Dict[str, Tuple[Optional[int], Optional[str]]] = {}
_CACHED = 8192


def _spelled(text: str) -> Optional[str]:
    try:
        return _SPELLED[text]
    except KeyError:
        moment = _date_nanos(text)
        found = None if moment is None else _date_key(moment)
        if len(text) <= 48:
            if len(_SPELLED) >= _CACHED:
                _SPELLED.clear()
            _SPELLED[text] = found
        return found


def _moment(text: Any) -> Tuple[Optional[int], Optional[str]]:
    """`fake._nanos` of a `_time` or `_ingest_time` value, and how it is stored."""
    if type(text) is not str:
        return _nanos(text), None
    try:
        return _MOMENTS[text]
    except KeyError:
        moment = _nanos(text)
        found = (moment, None if moment is None else _date_key(moment))
        if len(text) <= 48:
            if len(_MOMENTS) >= _CACHED:
                _MOMENTS.clear()
            _MOMENTS[text] = found
        return found


class _Notes(object):
    """What the walk over one event collects besides the kinds."""

    __slots__ = ("types", "folded", "keys", "long_date", "long", "odd")

    def __init__(self) -> None:
        #: The event holds something JSON does not have (a tuple, a key that is no
        #: `str`, a subclass of a JSON type, any other object). Set where the walk
        #: leaves its fast paths, so an event without one pays nothing for it.
        self.odd = False
        self.types: List[str] = []
        self.folded: List[str] = []
        self.keys: List[str] = []
        #: Some leaf may be a long value (255 bytes or more): the event has `_long`
        #: entries, which the index holds a key for.
        self.long = False
        #: A timestamp of 255 bytes or more was stored in its short spelling: the row
        #: no longer says that the field held a long value.
        self.long_date = False


def _leaf(value: Any, path: str, convert: bool, kinds: Optional[Dict[str, int]],
          notes: _Notes) -> Any:
    """One leaf: note its kind under its path, and return it as it is stored."""
    new = value
    if isinstance(value, str):
        bit = _TEXT
        if len(value) >= 20 and value[4] == "-" and value[7] == "-":
            spelled = _spelled(value)
            if spelled is not None:
                bit = _DATE
                if convert:
                    new = spelled
                    if len(value) >= 64 and is_long_value(value):
                        notes.long_date = True
                        notes.long = True
        if len(new) >= 64 and is_long_value(new):
            bit = 0  # too long for a value column: the field's kinds do not count it
            notes.long = True
    elif isinstance(value, bool):
        bit = _BOOL
    elif isinstance(value, int):
        bit = _INT
    elif isinstance(value, float):
        bit = _FLOAT
    else:
        # Anything else is a leaf by its text, as `flatten` reads it.
        text = str(value)
        bit = _DATE if _date_nanos(text) is not None else 0 if is_long_value(text) else _TEXT
        if len(text) >= 64:
            notes.long = True
    if kinds is None or not path:
        return new
    if path[:1] == "_":
        fixed = _RESERVED_KIND.get(path)
        if fixed is not None:
            bit = fixed
            if isinstance(new, str):
                if path == "_type":
                    notes.types.append(new)
                elif path == "_id" or path == "_file":
                    # Looked up as a whole, so the index holds a key for the value.
                    notes.keys.append(path + "=" + new)
                if path in ("_type", "_id", "_file"):
                    copy = folded(new)
                    if copy is not None:
                        notes.folded.append(copy)
    if bit:
        had = kinds.get(path, 0)
        if had | bit != had:
            kinds[path] = had | bit
    return new


def _walk(value: Any, path: str, convert: bool, kinds: Optional[Dict[str, int]],
          notes: _Notes) -> Any:
    """Walk a value the way `flatten` does, noting the kind of every leaf, and return
    the value as the engine stores it (`fake._as_stored`) when `convert` is set: the
    same object when nothing in it changes."""
    kind = type(value)
    if kind is str:
        # The commonest leaf, inline: text that cannot be a date and is not long.
        if kinds is not None and path and len(value) < 20 and path[:1] != "_":
            had = kinds.get(path, 0)
            if not had & _TEXT:
                kinds[path] = had | _TEXT
            return value
        return _leaf(value, path, convert, kinds, notes)
    if kind is not dict and kind is not list:
        if value is None:
            return value
        if kinds is not None and path and path[:1] != "_" \
                and (kind is int or kind is bool or kind is float):
            bit = _INT if kind is int else _BOOL if kind is bool else _FLOAT
            had = kinds.get(path, 0)
            if not had & bit:
                kinds[path] = had | bit
            return value
        if kind is not int and kind is not bool and kind is not float:
            notes.odd = True
        if isinstance(value, dict):
            new = _walk(dict(value), path, convert, kinds, notes)
            return new if convert else value
        if isinstance(value, (list, tuple)):
            new = _walk(list(value), path, convert, kinds, notes)
            return new if convert else value
        return _leaf(value, path, convert, kinds, notes)
    if kind is dict:
        out = None
        for key, child in value.items():
            name = key
            if type(key) is not str:
                name = str(key)
                notes.odd = True
            if path:
                new = _walk(child, path + "." + name, convert, kinds, notes)
            elif name == "_all":
                # A dict under an empty key is read as the top level again, where
                # `_all` is no field.
                new = _walk(child, name, convert, None, notes)
            else:
                new = _walk(child, name, convert, kinds, notes)
            if new is not child:
                if out is None:
                    out = dict(value)
                out[key] = new
        return value if out is None else out
    changed = False
    items = []
    for child in value:
        new = _walk(child, path, convert, kinds, notes)
        if new is not child:
            changed = True
        items.append(new)
    return items if changed else value


def _stored(event: Dict[str, Any], kinds: Dict[str, int], notes: _Notes) -> Dict[str, Any]:
    """`fake.stored_event(event)`, and on the way the kinds of its fields."""
    out: Dict[str, Any] = {}
    for key, value in event.items():
        if key == "_all":
            continue
        name = key
        if type(key) is not str:
            name = str(key)
            notes.odd = True
        if name == "_time" or name == "_ingest_time":
            spelled = _moment(value)[1]
            new: Any = value if spelled is None else spelled
            if type(new) is str:
                had = kinds.get(name, 0)
                if not had & _DATE:
                    kinds[name] = had | _DATE
            else:
                _walk(new, name, False, kinds, notes)
        elif name in _RESERVED_KIND:
            new = value
            _walk(new, name, False, kinds, notes)
        elif name:
            new = _walk(value, name, True, kinds, notes)
        else:
            new = _walk(value, "", True, kinds, notes)
        out[key] = new
    return out


def _place_of(given: str, key: str, places: Dict[str, List[int]]) -> Optional[int]:
    """The place of an event in the object `key` when its `_id` is the one ingest gives
    the event at that place, else None. Events of an object come in order, so only the
    place after the last one found is tried (the first place for a new object);
    `places` keeps it per object."""
    state = places.get(key)
    if state is None:
        if len(places) >= _ID_OBJECTS:
            places.clear()
        state = places[key] = [0, 0]
    elif state[1] >= _ID_MISSES:
        return None
    # Concurrent writers share this hint. Another writer can move it while the
    # ID is being computed. Only store the exact position that we verified.
    place = state[0]
    if event_id(key, place) == given:
        state[0] = place + 1
        state[1] = 0
        return place
    state[1] += 1
    return None


def prepare(event: Any, tokens: Set[str], kinds: Dict[str, int],
            places: Optional[Dict[str, List[int]]] = None,
            seen: Optional[Set[str]] = None, snapshot: bool = False,
            ascii_batch: Optional[List[str]] = None) -> Optional[Prepared]:
    """The row of an event, or None for an event the engine cannot store (no valid
    `_time`). The event's tokens are added to `tokens`, the kinds of its fields to
    `kinds` (`{path: bits of KIND_BITS}`). With `places` (kept by the caller from one
    event to the next) an `_id` that follows from the event's object and its place in
    it is not stored (`ID_PLACE`). With `snapshot`, a plain row comes with its JSON
    text (`Prepared.text`)."""
    if not isinstance(event, dict):
        return None
    time_ns = _moment(event.get("_time"))[0]
    if time_ns is None:
        return None
    notes = _Notes()
    stored = _stored(event, kinds, notes)
    row = stored
    for key in stored:
        if type(key) is str and key[:1] == HIDDEN:
            row = dict(((HIDDEN + HIDDEN + name) if type(name) is str and name[:1] == HIDDEN
                        else name, value) for name, value in stored.items())
            break
    derived = all_values(stored)
    given = event.get("_all")
    entries = all_values(event) if given is None else _entries(given)
    texts = derived
    if entries != derived:
        have = set(derived)
        wanted = set(entries)
        if have <= wanted:
            extra = [entry for entry in dict.fromkeys(entries) if entry not in have]
            if extra:
                row = dict(row) if row is stored else row
                row[EXTRA_ALL] = extra
                texts = derived + extra
                # An `_all` that came with the event goes into the row as it came: a
                # string of a class of its own is no plain value there either.
                if given is not None and not _only_str(extra):
                    notes.odd = True
        else:
            row = dict(row) if row is stored else row
            row[FULL_ALL] = entries
            texts = derived + [entry for entry in wanted if entry not in have]
            if given is not None and not _only_str(entries):
                notes.odd = True
    copies = _add_all_tokens(texts, tokens, seen, ascii_batch) + notes.folded
    tokens.update(notes.keys)
    # `_long`: what the search engine of the tests reads from the event as it came.
    if notes.long_date and not isinstance(event.get(LONG_FIELD), list):
        paths = long_value_paths(event)
        if paths != long_value_paths(stored):
            row = dict(row) if row is stored else row
            row[LONG_PATHS] = paths
    if copies:
        row = dict(row) if row is stored else row
        row[FOLDED] = list(dict.fromkeys(copies))
    if notes.long or LONG_FIELD in row:
        # A search for the events that hold a long value in a field (`_long: path`)
        # asks the index for this key.
        for path in long_paths_of(row):
            tokens.add(LONG_KEY + path)
    if places is not None:
        given, key = stored.get("_id"), stored.get("_file")
        if type(given) is str and len(given) == 16 and type(key) is str:
            place = _place_of(given, key, places)
            if place is not None:
                row = dict(row) if row is stored else row
                row["_id"] = None
                row[ID_PLACE] = place
    size = 0
    for text in texts:
        size += len(text)
    plain = not notes.odd
    taken = None
    if plain and snapshot:
        # Now, and not when the chunk is written: nothing but the engine's own code
        # ran on this row since it was walked, and it holds only what JSON has.
        try:
            taken = _AS_JSON(row).encode("utf-8", "surrogatepass")
        except (TypeError, ValueError, OverflowError, RecursionError, RuntimeError):
            taken = None        # nested too deep, or changing under this very call
    return Prepared(row, time_ns, notes.types, size, plain, taken)


# --------------------------------------------------------------------------- reading


def visible(row: Dict[str, Any]) -> Dict[str, Any]:
    """The event of a row: the row without the engine's own keys, with the `_id` that
    was left out."""
    for key in row:
        if type(key) is str and key[:1] == HIDDEN:
            break
    else:
        return row
    out = {}
    for key, value in row.items():
        if type(key) is str and key[:1] == HIDDEN:
            if key[:2] != HIDDEN + HIDDEN:
                continue
            key = key[2:]
        out[key] = value
    place = row.get(ID_PLACE)
    if place is not None:
        out["_id"] = event_id(row["_file"], place)
    return out


def long_paths_of(row: Dict[str, Any]) -> List[str]:
    """The `_long` values of a row: what a search on `_long` compares."""
    given = row.get(LONG_FIELD)
    if isinstance(given, list):
        return [str(item) for item in given]
    kept = row.get(LONG_PATHS)
    return list(kept) if kept is not None else long_value_paths(visible(row))


def row_time(row: Dict[str, Any]) -> Optional[int]:
    return _nanos(row.get("_time"))


def row_types(event: Dict[str, Any]) -> List[str]:
    """The `_type` values of an event: what a search on `_type` compares."""
    return [leaf for leaf in leaves_at(event, "_type") if isinstance(leaf, str)]


def _direct(value: Any, out: List[Any]) -> None:
    """The leaves at a path whose value is `value`: a scalar, or the scalars of a list."""
    if isinstance(value, (list, tuple)):
        for item in value:
            _direct(item, out)
    elif value is None or isinstance(value, dict):
        return
    elif isinstance(value, (str, int, float, bool)):
        out.append(value)
    else:
        out.append(str(value))


def _collect(value: Any, path: str, target: str, out: List[Any]) -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            if type(key) is not str:
                key = str(key)
            if not path and key == "_all":
                continue
            child_path = key if not path else path + "." + key
            if child_path == target:
                if child_path:
                    _direct(child, out)
                else:
                    _collect(child, child_path, target, out)
            elif not child_path or (target.startswith(child_path)
                                    and target[len(child_path)] == "."):
                _collect(child, child_path, target, out)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _collect(item, path, target, out)


def leaves_at(event: Dict[str, Any], path: str) -> List[Any]:
    """`flatten(event).get(path, [])` without building the other paths."""
    out: List[Any] = []
    if path:
        _collect(event, "", path, out)
    return out


class _lazy(object):
    """An attribute that is worked out when it is first read."""

    def __init__(self, compute: Any) -> None:
        self.compute = compute
        self.name = compute.__name__

    def __get__(self, doc: Any, owner: Any = None) -> Any:
        if doc is None:
            return self
        value = doc.__dict__[self.name] = self.compute(doc)
        return value


#: `an entry of _all -> its tokens`. The values of events repeat (a region, an account,
#: a user agent), and the token lists are only read.
_ENTRY_TOKENS: Dict[str, List[Optional[str]]] = {}


class LazyDoc(object):
    """One row as the query matchers of `trailgrep.engine.fake` read a document. What
    costs something (the flattened leaves, the tokens of `_all`) is built when a
    matcher asks for it, so a row that fails on its time costs almost nothing."""

    def __init__(self, row: Dict[str, Any], seq: int, index: str) -> None:
        self.row = row
        self.seq = seq
        self.index = index

    @_lazy
    def source(self) -> Dict[str, Any]:
        return visible(self.row)

    @_lazy
    def leaves(self) -> Dict[str, List[Any]]:
        return flatten(self.source)

    @_lazy
    def all_tokens(self) -> List[List[Optional[str]]]:
        row = self.row
        entries = row.get(FULL_ALL)
        if entries is None:
            entries = all_values(self.source)
            extra = row.get(EXTRA_ALL)
            if extra:
                entries = entries + list(extra)
        known = _ENTRY_TOKENS
        out = []
        for entry in entries:
            if type(entry) is not str:
                entry = str(entry)
            tokens = known.get(entry)
            if tokens is None:
                tokens = _tokens(entry)
                if len(entry) <= 96:
                    if len(known) >= 100000:
                        known.clear()
                    known[entry] = tokens
            out.append(tokens)
        return out

    @_lazy
    def time_ns(self) -> Optional[int]:
        return _nanos(self.row.get("_time"))

    @_lazy
    def ingest_ns(self) -> Optional[int]:
        ingest = _nanos(self.row.get("_ingest_time"))
        return None if ingest is None else ingest - ingest % 1000000000

    @_lazy
    def long_values(self) -> List[str]:
        return long_paths_of(self.row)

    @_lazy
    def _token_cache(self) -> Dict[str, Any]:
        return {}

    text_tokens = _Doc.text_tokens
    raw_values = _Doc.raw_values
    column = _Doc.column
    present = _Doc.present
    datetime = _Doc.datetime


class ThinDoc(object):
    """What an aggregation reads of a document: the leaves of the fields it names and
    the two times. Documents that agree in all of that are one object, so a count over
    millions of events keeps a pointer per event."""

    __slots__ = ("leaves", "time_ns", "ingest_ns")

    def __init__(self, leaves: Dict[str, List[Any]], time_ns: Optional[int],
                 ingest_ns: Optional[int]) -> None:
        self.leaves = leaves
        self.time_ns = time_ns
        self.ingest_ns = ingest_ns

    raw_values = _Doc.raw_values
    column = _Doc.column
    datetime = _Doc.datetime


def agg_fields(spec: Any, into: Optional[Dict[str, None]] = None) -> List[str]:
    """Every field an aggregation body names, in the order met."""
    found: Dict[str, None] = {} if into is None else into
    if isinstance(spec, dict):
        for body in spec.values():
            if not isinstance(body, dict):
                continue
            for key, inner in body.items():
                if key in ("aggs", "aggregations"):
                    agg_fields(inner, found)
                elif isinstance(inner, dict) and isinstance(inner.get("field"), str):
                    found[inner["field"]] = None
    return list(found)


def tokens_of(texts: Iterable[str]) -> Set[str]:
    """The index tokens of some strings."""
    out: Set[str] = set()
    for text in texts:
        _add_tokens(text, out)
    return out


def index_keys(row: Dict[str, Any]) -> Set[str]:
    """Everything the token index holds for one row: what `prepare` added to `tokens`
    when the row was made. Used to build a chunk's index again from its rows."""
    event = visible(row)
    texts = all_values(event)
    for key in (EXTRA_ALL, FULL_ALL):
        more = row.get(key)
        if more:
            texts = texts + [str(entry) for entry in more]
    out = tokens_of(texts)
    for name in ("_id", "_file"):
        for leaf in leaves_at(event, name):
            if isinstance(leaf, str):
                out.add(name + "=" + leaf)
    for path in long_paths_of(row):
        out.add(LONG_KEY + path)
    return out
