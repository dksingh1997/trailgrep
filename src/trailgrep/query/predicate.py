"""Row matcher: the in-memory truth for filters. See docs/spec/query-language.md, sections
2 and 7.2.

`compile_predicate(node)` turns a filter AST into a closure `event -> bool`. Everything that
can be worked out from the query (tokens, globs, numbers, networks) is worked out once at
compile time. A term on a plain field path walks the event along that path; only bare terms
and field globs look at every leaf.

The path helpers at the top (`path_leaves`, `field_leaves`, `rfc3339_micros`, ...) are also
used by `expr.py` and `stages.py`, so that "the leaves of a field" has one definition here
and it agrees with `trailgrep.core.flatten`.

Equality on a timestamp (`=`, `!=`, `in (...)`) compares instants, on every plain field
but the few whose strings are kept as written (`compares_instants`): a filter then means
the same on events as they were written, which is what a stream rule matches, and as the
engine hands them back, which is what a search matches. `instant_key` is the comparison,
and `expr.py` and `stages.py` use it for `where`, `sort`, `min` and `max`.
"""

import ipaddress
import operator
import re
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

from ..core.flatten import ALL_FIELD, iter_leaves, leaf_to_str, searchable_leaves, stored_date
from ..core.timeutil import TimeError, parse_rfc3339
from ..core.tokenize import MAX_TOKEN_BYTES, token_patterns, tokenize
from . import ast
from .errors import QueryError
from .lexer import _LARGEST, _MOST_DIGITS

__all__ = ["compile_predicate"]

Predicate = Callable[[Dict[str, Any]], bool]
LeafTest = Callable[[Any], bool]

_COMPARE = {">": operator.gt, ">=": operator.ge, "<": operator.lt, "<=": operator.le}
_NUMBER = re.compile(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?\Z")
#: A whole number of up to 300 digits: inside the range of a number whatever its digits
#: are, so it is read without a look at its size. `_LONG_INTEGER` is one of any length.
_INTEGER = re.compile(r"[+-]?[0-9]{1,300}\Z")
_LONG_INTEGER = re.compile(r"[+-]?[0-9]+\Z")
#: Fields the engine stores as datetimes; comparisons on them are by instant, not by text.
TIME_FIELDS = frozenset(("_time", "_ingest_time"))
#: The virtual field that names the index of an event; see docs/spec/event-model.md.
INDEX_FIELD = "_index"
#: Fields whose strings are kept as they were written, so a timestamp in one of them is
#: text: the fields the engine does not tokenise (`enginefilter.RAW_FIELDS`), `_all` and
#: the virtual `_index`. Equality on any other plain field compares timestamps as instants.
AS_WRITTEN_FIELDS = frozenset(("_type", "_id", "_file", ALL_FIELD, INDEX_FIELD))

# --------------------------------------------------------------------------- small parsers


def parse_number(text: Any) -> Union[int, float, None]:
    """`"42"` -> 42, `"1.5e3"` -> 1500.0, anything else (or a non-finite result) -> None.

    A number in an event has the limit of a number a query writes (`lexer._LARGEST`): the
    largest a float holds. A whole number beyond it is not a number: no average, deviation
    or percentile can be taken of it, and it is text like any other run of characters."""
    if not isinstance(text, str) or not _NUMBER.match(text):
        return None
    if _INTEGER.match(text):
        return int(text)
    if len(text) > 300 and _LONG_INTEGER.match(text):
        return _long_whole_number(text)
    number = float(text)
    if number != number or number in (float("inf"), float("-inf")):
        return None
    return number


def _long_whole_number(text: str) -> Optional[int]:
    """The value of a whole number of more than 300 digits, or None when it is beyond
    the largest number.

    The digits are counted before they are read, as the lexer counts those of a literal:
    reading them takes time that grows with the square of their count (a million digits
    are seconds, in one call that nothing interrupts), and Python 3.9.14 and later refuse
    to read more than 4,300 of them, with a ValueError."""
    digits = text.lstrip("+-0")
    if len(digits) > _MOST_DIGITS:
        return None
    value = int(digits or "0")
    if value > _LARGEST:
        return None
    return -value if text[0] == "-" else value


def ipv4_int(text: str) -> Optional[int]:
    """A dotted quad as an integer, or None. Same strictness as `ipaddress` (no leading
    zeros, ASCII digits only), without its cost."""
    parts = text.split(".")
    if len(parts) != 4:
        return None
    number = 0
    for part in parts:
        size = len(part)
        if size == 0 or size > 3 or not (part.isascii() and part.isdigit()):
            return None
        if size > 1 and part[0] == "0":
            return None
        octet = int(part)
        if octet > 255:
            return None
        number = (number << 8) | octet
    return number


def ipv6_int(text: str) -> Optional[int]:
    if ":" not in text:
        return None
    try:
        return int(ipaddress.IPv6Address(text))
    except ValueError:
        return None


def parse_network(text: Any) -> Optional[Tuple[int, int, int]]:
    """A value in CIDR form as `(version, base, mask)`, or None when it is not a network.
    Host bits are allowed and ignored (`10.1.2.3/8` is `10.0.0.0/8`)."""
    if not isinstance(text, str) or "/" not in text:
        return None
    try:
        net = ipaddress.ip_network(text.strip(), strict=False)
    except ValueError:
        return None
    return net.version, int(net.network_address), int(net.netmask)


class NetworkSet:
    """Many networks, probed from the longest prefix to the shortest."""

    def __init__(self) -> None:
        self._by_mask: Dict[int, Dict[int, Dict[int, Any]]] = {4: {}, 6: {}}
        self._order: Dict[int, List[Tuple[int, Dict[int, Any]]]] = {4: [], 6: []}

    def __bool__(self) -> bool:
        return bool(self._order[4] or self._order[6])

    def add(self, network: Tuple[int, int, int], payload: Any = True) -> None:
        """The first payload added for a network wins."""
        version, base, mask = network
        masks = self._by_mask[version]
        if mask not in masks:
            masks[mask] = {}
            self._order[version] = sorted(masks.items(), key=lambda item: -item[0])
        masks[mask].setdefault(base, payload)

    def find(self, text: str) -> Any:
        """Payload of the most specific network holding the address `text`, else None."""
        order = self._order[4]
        if order:
            address = ipv4_int(text)
            if address is not None:
                for mask, bases in order:
                    hit = bases.get(address & mask)
                    if hit is not None:
                        return hit
                return None
        order = self._order[6]
        if order:
            address = ipv6_int(text)
            if address is not None:
                for mask, bases in order:
                    hit = bases.get(address & mask)
                    if hit is not None:
                        return hit
        return None


_EPOCH = parse_rfc3339("1970-01-01T00:00:00Z")
_HOUR_CACHE: Dict[str, Optional[int]] = {}


def _slow_micros(text: str) -> Optional[int]:
    try:
        moment = parse_rfc3339(text)
    except (TimeError, ValueError, OverflowError):
        return None
    delta = moment - _EPOCH
    return (delta.days * 86400 + delta.seconds) * 1000000 + delta.microseconds


def rfc3339_micros(text: Any) -> Optional[int]:
    """Microseconds since the epoch for an RFC 3339 string, or None. The two forms ingest
    writes (`...:SSZ` and `...:SS.mmmZ`) take a fast path that caches the hour."""
    if not isinstance(text, str):
        return None
    size = len(text)
    if (size == 24 or size == 20) and text[size - 1] == "Z" and text[10] == "T" \
            and text[13] == ":" and text[16] == ":" and text.isascii():
        minute, second = text[14:16], text[17:19]
        if minute.isdigit() and second.isdigit() and minute < "60":
            micros = 0
            if size == 24:
                milli = text[20:23]
                if text[19] != "." or not milli.isdigit():
                    return _slow_micros(text)
                micros = int(milli) * 1000
            hour = text[:13]
            base = _HOUR_CACHE.get(hour, -1)
            if base == -1:
                base = _slow_micros(hour + ":00:00Z")
                if len(_HOUR_CACHE) >= 20000:
                    _HOUR_CACHE.clear()
                _HOUR_CACHE[hour] = base
            if base is None:
                return None
            # parse_rfc3339 clamps a leap second to :59, so this does too.
            return base + int(minute) * 60000000 + min(int(second), 59) * 1000000 + micros
    return _slow_micros(text)


_INSTANT_KEYS: Dict[str, Optional[str]] = {}
#: `2026-12-24T10` -> whether every second of that hour, in UTC, is a date that the engine
#: spells as it is written here.
_WHOLE_HOURS: Dict[str, bool] = {}


def instant_key(value: Any) -> Optional[str]:
    """The instant a timestamp names, as a string that compares the way instants do:
    equal for two spellings of one instant (`...T10:00:00.000Z`, `...T15:30:00+05:30`),
    smaller for the earlier one. None for anything that is not a string the engine keeps
    as a date (no zone, no seconds, a date alone, a number).

    It is the engine's spelling of the timestamp (`core.flatten.stored_date`, the one
    definition of which strings are dates and which instant they name, wrapped years
    included) without its `Z`: a fixed-width head and then the fraction without trailing
    zeros, so `...05` < `...05.5` < `...05.51` < `...06`. `key + "Z"` is that spelling."""
    if value.__class__ is not str:
        return None
    size = len(value)
    if size < 20 or value[13] != ":":
        return None
    if value[size - 1] == "Z" and value[10] == "T" and value[16] == ":":
        # What ingest and the engine write, `...:SSZ` and `...:SS.fffZ`: once the hour is
        # known to be one that `stored_date` leaves as written, only the minute, the
        # second and the fraction are left to read. Anything else goes to `stored_date`.
        hour = value[:13]
        whole = _WHOLE_HOURS.get(hour)
        if whole is None:
            if len(_WHOLE_HOURS) >= 20000:
                _WHOLE_HOURS.clear()
            # Not the last year the engine holds: its last hour ends early.
            whole = _WHOLE_HOURS[hour] = (
                hour[:4] < "2262" and stored_date(hour + ":00:00Z") == hour + ":00:00Z")
        if whole:
            minute, second = value[14:16], value[17:19]
            if minute < "60" and second < "60" and minute.isdigit() and second.isdigit() \
                    and minute.isascii() and second.isascii():
                if size == 20:
                    return value[:19]
                if value[19] == "." and size > 21:
                    digits = value[20:size - 1]
                    if digits.isdigit() and digits.isascii():
                        digits = digits[:9].rstrip("0")
                        return value[:19] + "." + digits if digits else value[:19]
    key = _INSTANT_KEYS.get(value, False)
    if key is False:
        spelled = stored_date(value)
        key = None if spelled is None else spelled[:-1]
        if len(_INSTANT_KEYS) >= 8192:
            _INSTANT_KEYS.clear()
        _INSTANT_KEYS[value] = key
    return key


def compares_instants(field: Any) -> bool:
    """Does `=`, `!=` and `in (...)` on this field compare timestamps as instants? True
    for a plain field whose strings the engine may keep as dates; a field glob and the
    fields in AS_WRITTEN_FIELDS compare text. (The fields `enginefilter.same_instant`
    rewrites for the engine: the two agree, so a filter means the same thing in a search
    and where no search is run, as in a stream rule.)"""
    return isinstance(field, str) and "*" not in field and field not in AS_WRITTEN_FIELDS


# --------------------------------------------------------------------------- walking a path


#: The most parts between dots a field name may have. The table below holds a key for
#: every pair of positions, so its size grows with the cube of the parts: a name of
#: 1,400 parts took a gigabyte and seconds before any limit of a search was looked at.
MAX_PATH_PARTS = 64


def _path_table(path: str) -> Tuple[int, Tuple[Tuple[Tuple[str, int], ...], ...]]:
    """For each position in the dotted path, the keys a dict may hold there and the position
    after each: a key may itself contain dots (`{"a.b": 1}` is the path `a.b`)."""
    segments = path.split(".")
    count = len(segments)
    if count > MAX_PATH_PARTS:
        raise QueryError("a field name has at most %d parts between dots; this one has %d"
                         % (MAX_PATH_PARTS, count))
    table = tuple(
        tuple((".".join(segments[i:j]), j) for j in range(i + 1, count + 1))
        for i in range(count)
    )
    return count, table


def path_any(path: str, test: LeafTest) -> Predicate:
    """`event -> bool`: does any leaf of the plain path satisfy `test`? Same leaves as
    `flatten(event)[path]`, found without flattening the event."""
    count, table = _path_table(path)
    # At the root the path so far is empty: `_all` is skipped there, and a key that is the
    # empty string adds nothing to the path (see core.flatten.iter_leaves).
    top_keys = tuple(item for item in table[0] if item[0] not in ("", "_all"))

    def walk(value: Any, start: int) -> bool:
        if isinstance(value, dict):
            if start == count:
                return False
            for key, after in table[start]:
                if key in value and walk(value[key], after):
                    return True
            return False
        if isinstance(value, (list, tuple)):
            for item in value:
                if walk(item, start):
                    return True
            return False
        if start != count or value is None:
            return False
        return test(value)

    def top(value: Any) -> bool:
        if isinstance(value, dict):
            for key, after in top_keys:
                if key in value and walk(value[key], after):
                    return True
            if "" in value:
                return top(value[""])
            return False
        if isinstance(value, (list, tuple)):
            for item in value:
                if top(item):
                    return True
        return False

    return top


def _has_leaf(value: Any) -> bool:
    if isinstance(value, dict):
        for child in value.values():
            if _has_leaf(child):
                return True
        return False
    if isinstance(value, (list, tuple)):
        for item in value:
            if _has_leaf(item):
                return True
        return False
    return value is not None


def path_exists(path: str) -> Predicate:
    """`event -> bool`: is there a leaf at the plain path or anywhere below it? This is
    what `exists` means in the engine: an object exists when one of its fields does."""
    count, table = _path_table(path)
    top_keys = tuple(item for item in table[0] if item[0] not in ("", "_all"))
    segments = path.split(".")
    # A key may hold dots and reach below the path: `{"a.b": 1}` is a field below `a`.
    longer = tuple(".".join(segments[start:]) + "." for start in range(count))

    def below(value: Dict[str, Any], start: int) -> bool:
        prefix = longer[start]
        for key in value:
            if type(key) is str and key.startswith(prefix) and _has_leaf(value[key]):
                return True
        return False

    def walk(value: Any, start: int) -> bool:
        if start == count:
            return _has_leaf(value)
        if isinstance(value, dict):
            for key, after in table[start]:
                if key in value and walk(value[key], after):
                    return True
            return below(value, start)
        if isinstance(value, (list, tuple)):
            for item in value:
                if walk(item, start):
                    return True
        return False

    def top(value: Any) -> bool:
        if isinstance(value, dict):
            for key, after in top_keys:
                if key in value and walk(value[key], after):
                    return True
            if "" in value and top(value[""]):
                return True
            return bool(path) and below(value, 0)
        if isinstance(value, (list, tuple)):
            for item in value:
                if top(item):
                    return True
        return False

    return top


def path_leaves(path: str) -> Callable[[Dict[str, Any]], List[Any]]:
    """`event -> leaves` of a plain path, in document order. Equal to
    `flatten(event).get(path, [])`."""
    count, table = _path_table(path)
    top_keys = tuple(item for item in table[0] if item[0] not in ("", "_all"))
    top_wanted = dict(top_keys)
    wanted_at = tuple(dict(keys) for keys in table)
    single = top_keys[0][0] if count == 1 and top_keys else None

    def walk(value: Any, start: int, out: List[Any]) -> None:
        if isinstance(value, dict):
            if start == count:
                return
            keys = table[start]
            if len(keys) == 1:
                key, after = keys[0]
                if key in value:
                    walk(value[key], after, out)
                return
            # Several keys can lead on from here; keep the order the dict has them in.
            wanted = wanted_at[start]
            for key in value:
                after = wanted.get(key)
                if after is not None:
                    walk(value[key], after, out)
            return
        if isinstance(value, (list, tuple)):
            for item in value:
                walk(item, start, out)
            return
        if start != count or value is None:
            return
        out.append(value if isinstance(value, (str, int, float, bool)) else str(value))

    def top(value: Any, out: List[Any]) -> None:
        if isinstance(value, dict):
            for key in value:
                if key == "":
                    top(value[key], out)
                    continue
                after = top_wanted.get(key)
                if after is not None:
                    walk(value[key], after, out)
        elif isinstance(value, (list, tuple)):
            for item in value:
                top(item, out)

    def leaves(event: Dict[str, Any]) -> List[Any]:
        out: List[Any] = []
        if single is not None and type(event) is dict and "" not in event:
            if single in event:
                value = event[single]
                if type(value) is str:
                    out.append(value)
                else:
                    walk(value, 1, out)
            return out
        top(event, out)
        return out

    return leaves


def field_glob(pattern: str) -> "re.Pattern":
    """Compile a field glob: `*` is any run of characters inside one segment, `**` any run
    of characters across segments. A `**` that is a whole segment before a dot stands for
    zero or more segments, so `**.x` also matches the top-level field `x`."""
    out = []
    i = 0
    while i < len(pattern):
        if pattern[i] == "*":
            j = i
            while j < len(pattern) and pattern[j] == "*":
                j += 1
            if j - i > 1 and (i == 0 or pattern[i - 1] == ".") and pattern[j:j + 1] == ".":
                out.append(r"(?:.*\.)?")
                j += 1
            else:
                out.append(".*" if j - i > 1 else "[^.]*")
            i = j
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.compile("".join(out), re.DOTALL)


def glob_any(pattern: str, test: LeafTest) -> Predicate:
    """`event -> bool`: does any leaf of any flattened path matching the glob satisfy `test`?"""
    fullmatch = field_glob(pattern).fullmatch
    # `_index` is virtual: `execute` adds it to the events it returns, no stored event has it.
    known: Dict[str, bool] = {INDEX_FIELD: False}

    def check(event: Dict[str, Any]) -> bool:
        for path, leaf in iter_leaves(event):
            wanted = known.get(path)
            if wanted is None:
                wanted = fullmatch(path) is not None
                if len(known) < 20000:
                    known[path] = wanted
            if wanted and test(leaf):
                return True
        return False

    return check


def field_leaves(field: str) -> Callable[[Dict[str, Any]], List[Any]]:
    """`event -> leaves` for a field that may be a glob."""
    if "*" not in field:
        return path_leaves(field)
    fullmatch = field_glob(field).fullmatch

    def leaves(event: Dict[str, Any]) -> List[Any]:
        return [leaf for path, leaf in iter_leaves(event) if fullmatch(path)]

    return leaves


# --------------------------------------------------------------------------- leaf tests

#: A run of ASCII letters and digits that `tokenize` drops for its length.
_ASCII_LONG_TOKEN = re.compile(r"[a-z0-9]{%d}" % MAX_TOKEN_BYTES)


def _phrase_test(patterns: List[str], wildcard: bool) -> Callable[[str], bool]:
    """Test for "these token patterns match consecutive tokens of the text".

    ASCII text (nearly every log value) is checked with one regex over the lowercased
    text, which is exactly what tokenising would give. Anything else is tokenised with
    `core.tokenize.tokenize` and compared token by token.
    """
    ascii_parts = []
    one_regex = True
    token_tests: List[Optional[Callable[[str], Any]]] = []
    literals: List[str] = []
    for pattern in patterns:
        if not wildcard:
            ascii_parts.append(re.escape(pattern))
            literals.append(pattern)
            continue
        if pattern.strip("*") == "":
            ascii_parts.append("[a-z0-9]+")
            token_tests.append(None)  # any one token
            continue
        ascii_piece = []
        for run in re.split(r"([*?])", pattern):
            if run == "*":
                ascii_piece.append("[a-z0-9]*")
            elif run == "?":
                ascii_piece.append("[a-z0-9]")
            elif run:
                ascii_piece.append(re.escape(run))
                literals.append(run)
        ascii_parts.append("".join(ascii_piece))
        token_tests.append(_glob_match(pattern))
        # Two stars in one token give the one regex below several ways to share a run of
        # letters between them, and it tries them all: such a phrase goes token by token.
        if pattern.count("*") > 1:
            one_regex = False
    search = re.compile(
        "(?<![a-z0-9])" + "[^a-z0-9]+".join(ascii_parts) + "(?![a-z0-9])", re.DOTALL
    ).search
    anchor = max(literals, key=len) if literals else ""
    size = len(patterns)
    first = patterns[0]

    def tokens_match(tokens: List[str]) -> bool:
        if not wildcard:
            if size == 1:
                return first in tokens
            for i in range(len(tokens) - size + 1):
                if tokens[i] == first and tokens[i:i + size] == patterns:
                    return True
            return False
        for i in range(len(tokens) - size + 1):
            for j in range(size):
                check = token_tests[j]
                if check is not None and not check(tokens[i + j]):
                    break
            else:
                return True
        return False

    def test(text: str) -> bool:
        if text.isascii():
            low = text.lower()
            if anchor not in low:
                return False
            # A token of 255 bytes or more is dropped by the tokenizer; leave that to it.
            if one_regex and (
                    len(low) < MAX_TOKEN_BYTES or _ASCII_LONG_TOKEN.search(low) is None):
                return search(low) is not None
        return tokens_match(tokenize(text))

    return test


def _glob_test(pattern: str) -> Callable[[str], bool]:
    """Case-sensitive glob over a whole string: `*` any run of characters, `?` one."""
    if pattern.strip("*") == "":
        return lambda text: True
    if "?" not in pattern:
        body = pattern.strip("*")
        if "*" not in body:
            head, tail = pattern.startswith("*"), pattern.endswith("*")
            if head and tail:
                return lambda text: body in text
            if tail:
                return lambda text: text.startswith(body)
            return lambda text: text.endswith(body)
    return _glob_match(pattern)


def _glob_piece(piece: str) -> Callable[[str, int, int], int]:
    """`(text, start, end) -> index` of the first place between `start` and `end` where a
    piece of a glob that holds no `*` fits, or -1. `?` is exactly one character."""
    if "?" not in piece:
        return lambda text, start, end: text.find(piece, start, end)
    search = re.compile(
        "".join("." if ch == "?" else re.escape(ch) for ch in piece), re.DOTALL
    ).search

    def find(text: str, start: int, end: int) -> int:
        found = search(text, start, end)
        return -1 if found is None else found.start()

    return find


def _glob_match(pattern: str) -> Callable[[str], bool]:
    """The glob as a test of a whole string that never goes back over the text.

    The pattern is cut at its stars. The first piece has to stand at the start and the
    last at the end; each piece between them is taken at the first place it fits after
    the one before it, which leaves the most text for the pieces that follow. One regex
    with `.*` for each star gives the same answers, but tries every way to place the
    pieces before it says no: n letters and k stars cost it n**k steps.
    """
    pieces = pattern.split("*")
    first, last = pieces[0], pieces[-1]
    first_size, last_size = len(first), len(last)
    first_at, last_at = _glob_piece(first), _glob_piece(last)
    if len(pieces) == 1:
        return lambda text: len(text) == first_size and first_at(text, 0, first_size) == 0
    middle = [(_glob_piece(piece), len(piece)) for piece in pieces[1:-1] if piece]

    def test(text: str) -> bool:
        end = len(text) - last_size
        if end < first_size:
            return False
        if first_at(text, 0, first_size) != 0 or last_at(text, end, len(text)) != end:
            return False
        at = first_size
        for find, size in middle:
            at = find(text, at, end)
            if at < 0:
                return False
            at += size
        return True

    return test


def _on_text(test: Callable[[str], bool]) -> LeafTest:
    def leaf_test(leaf: Any) -> bool:
        return test(leaf if type(leaf) is str else leaf_to_str(leaf))

    return leaf_test


def _token_test(value: ast.Value, what: str) -> Callable[[str], bool]:
    if not value.quoted and ("*" in value.text or "?" in value.text):
        patterns = token_patterns(value.text)
        wildcard = True
    else:
        patterns = tokenize(value.text)
        wildcard = False
    if not patterns:
        raise QueryError(
            "%s has no searchable token in %r; use = to compare the whole value"
            % (what, value.text)
        )
    return _phrase_test(patterns, wildcard)


def _network_test(network: Tuple[int, int, int]) -> LeafTest:
    version, base, mask = network
    parse = ipv4_int if version == 4 else ipv6_int

    def leaf_test(leaf: Any) -> bool:
        if type(leaf) is not str:
            leaf = leaf_to_str(leaf)
        address = parse(leaf)
        return address is not None and address & mask == base

    return leaf_test


def _equals_test(text: str, instants: bool = False) -> LeafTest:
    """`f=text`. With `instants`, a `text` that is a timestamp equals every spelling of
    its instant: `2026-12-24T10:00:00.000Z` finds `2026-12-24T10:00:00Z` and
    `2026-12-24T15:30:00+05:30`."""
    moment = instant_key(text) if instants else None
    if moment is not None:
        def leaf_test(leaf: Any) -> bool:
            if type(leaf) is not str:
                return leaf_to_str(leaf) == text
            return leaf == text or instant_key(leaf) == moment

        return leaf_test
    number = parse_number(text)
    if number is None:
        def leaf_test(leaf: Any) -> bool:
            return (leaf if type(leaf) is str else leaf_to_str(leaf)) == text
    else:
        def leaf_test(leaf: Any) -> bool:
            kind = type(leaf)
            if kind is str:
                return leaf == text
            if kind is int or kind is float:
                return leaf == number
            return leaf_to_str(leaf) == text
    return leaf_test


def _compare_test(field: str, op: str, text: str) -> LeafTest:
    compare = _COMPARE[op]
    number = parse_number(text)
    moment = rfc3339_micros(text) if field in TIME_FIELDS else None

    def leaf_test(leaf: Any) -> bool:
        kind = type(leaf)
        if kind is str:
            if moment is not None:
                micros = rfc3339_micros(leaf)
                if micros is not None:
                    return compare(micros, moment)
            return compare(leaf, text)
        if number is not None and (kind is int or kind is float):
            return compare(leaf, number)
        return compare(leaf_to_str(leaf), text)

    return leaf_test


def _in_values_test(values: Tuple[Any, ...], instants: bool = False) -> LeafTest:
    """`f in (...)`. With `instants`, a value that is a timestamp stands for its instant,
    as in `_equals_test`."""
    texts = set()
    networks = NetworkSet()
    moments = set()
    for value in values:
        text = value if isinstance(value, str) else leaf_to_str(value)
        texts.add(text)
        network = parse_network(text)
        if network is not None:
            networks.add(network)
        moment = instant_key(value) if instants else None
        if moment is not None:
            moments.add(moment)
    if moments:
        def leaf_test(leaf: Any) -> bool:
            if type(leaf) is not str:
                leaf = leaf_to_str(leaf)
            elif instant_key(leaf) in moments:  # None, for text, is never in the set
                return True
            return leaf in texts or (bool(networks) and networks.find(leaf) is not None)
    elif not networks:
        def leaf_test(leaf: Any) -> bool:
            return (leaf if type(leaf) is str else leaf_to_str(leaf)) in texts
    else:
        def leaf_test(leaf: Any) -> bool:
            text = leaf if type(leaf) is str else leaf_to_str(leaf)
            return text in texts or networks.find(text) is not None
    return leaf_test


def _always(leaf: Any) -> bool:
    return True


def term_network(value: ast.Value) -> Optional[Tuple[int, int, int]]:
    """The network an unquoted value in CIDR form names, else None. A quoted value is the
    literal string: `f="0.0.0.0/0"` compares text, `f=10.0.0.0/8` tests membership."""
    if value.quoted:
        return None
    return parse_network(value.text)


def term_leaf_test(field: str, op: str, value: ast.Value) -> LeafTest:
    """The test one leaf of `field` must pass. Quoting switches wildcards and networks
    off; a quoted value may still be a number. `=` with a timestamp compares instants
    on the fields that `compares_instants` names."""
    text = value.text
    if op in _COMPARE:
        return _compare_test(field, op, text)
    network = term_network(value)
    if network is not None:
        return _network_test(network)
    wild = not value.quoted and ("*" in text or "?" in text)
    if op == ":":
        if wild and text == "*":
            return _always
        return _on_text(_token_test(value, "%s:" % field))
    if wild:
        if text.strip("*") == "":
            return _always
        return _on_text(_glob_test(text))
    return _equals_test(text, compares_instants(field))


# --------------------------------------------------------------------------- compiler

_PLAIN, _GLOB, _BARE = 0, 1, 2  # cost classes; cheaper children of and/or run first


def _true(event: Dict[str, Any]) -> bool:
    return True


def _false(event: Dict[str, Any]) -> bool:
    return False


def _on_field(field: Any, test: LeafTest) -> Tuple[Predicate, int]:
    if not isinstance(field, str):
        raise QueryError("a field name must be text, not %r" % (field,))
    if "*" in field:
        return glob_any(field, test), _GLOB
    if test is _always:
        return path_exists(field), _PLAIN
    return path_any(field, test), _PLAIN


def _bare(test: Callable[[str], bool], shared: List[Any]) -> Predicate:
    """A bare term: any searchable leaf of the event. `shared[0]` holds `(event, leaves)`
    for the event being matched, so that several bare terms flatten it once."""

    def check(event: Dict[str, Any]) -> bool:
        entry = shared[0]
        if entry[0] is event:
            leaves = entry[1]
        else:
            if INDEX_FIELD in event:
                # Virtual, added to returned events by `execute`; never part of `_all`.
                leaves = searchable_leaves(dict(
                    (key, value) for key, value in event.items() if key != INDEX_FIELD))
            else:
                leaves = searchable_leaves(event)
            shared[0] = (event, leaves)
        for text in leaves:
            if test(text):
                return True
        return False

    return check


def _compile(node: Any, shared: List[Any]) -> Tuple[Predicate, int]:
    if node is None or isinstance(node, ast.MatchAll):
        return _true, _PLAIN
    if isinstance(node, (ast.And, ast.Or)):
        compiled = [_compile(child, shared) for child in node.children]
        compiled.sort(key=lambda item: item[1])  # stable: order is kept inside a class
        parts = tuple(item[0] for item in compiled)
        cost = max([item[1] for item in compiled] or [_PLAIN])
        if isinstance(node, ast.And):
            if not parts:
                return _true, cost
            if len(parts) == 1:
                return parts[0], cost
            if len(parts) == 2:
                first, second = parts
                return (lambda event: first(event) and second(event)), cost

            def all_of(event: Dict[str, Any]) -> bool:
                for part in parts:
                    if not part(event):
                        return False
                return True

            return all_of, cost
        if not parts:
            return _false, cost
        if len(parts) == 1:
            return parts[0], cost
        if len(parts) == 2:
            first, second = parts
            return (lambda event: first(event) or second(event)), cost

        def any_of(event: Dict[str, Any]) -> bool:
            for part in parts:
                if part(event):
                    return True
            return False

        return any_of, cost
    if isinstance(node, ast.Not):
        inner, cost = _compile(node.child, shared)
        return (lambda event: not inner(event)), cost
    if isinstance(node, ast.Exists):
        return _on_field(node.field, _always)  # a plain path: a leaf at it or below it
    if isinstance(node, ast.InValues):
        return _on_field(node.field, _in_values_test(tuple(node.values),
                                                     compares_instants(node.field)))
    if isinstance(node, ast.InSet):
        raise QueryError(
            "`%s in <table>` was not resolved to a list of values before matching" % node.field
        )
    if isinstance(node, ast.Term):
        return _compile_term(node, shared)
    raise QueryError("cannot match on %r: not a filter node" % (node,))


def _compile_term(term: ast.Term, shared: List[Any]) -> Tuple[Predicate, int]:
    op, value = term.op, term.value
    if not isinstance(value, ast.Value):
        raise QueryError("a filter term needs a value, not %r" % (value,))
    if op == "!=":
        inner, cost = _compile_term(ast.Term(term.field, "=", value), shared)
        return (lambda event: not inner(event)), cost
    if op not in (":", "=") and op not in _COMPARE:
        raise QueryError("unknown filter operator %r" % (op,))
    if term.field is None:
        if op != ":":
            raise QueryError("a term without a field cannot use the operator %s" % op)
        if not value.quoted and value.text == "*":
            return _true, _PLAIN
        return _bare(_token_test(value, "the search term"), shared), _BARE
    return _on_field(term.field, term_leaf_test(term.field, op, value))


_NOTHING = (None, None)


def compile_predicate(node: Any) -> Predicate:
    """Compile a filter AST into `event -> bool`. Raises QueryError for a term that cannot
    be matched (no token, unknown operator) and for an unresolved `InSet`."""
    shared: List[Any] = [_NOTHING]
    predicate, cost = _compile(node, shared)
    if cost < _BARE:
        return predicate

    def matches(event: Dict[str, Any]) -> bool:
        try:
            return predicate(event)
        finally:
            shared[0] = _NOTHING  # never keep an event, or its leaves, between calls

    return matches
