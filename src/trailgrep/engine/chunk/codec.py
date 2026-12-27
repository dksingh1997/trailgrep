"""The chunk codec: a list of events in, compact bytes out, the exact events back.

    encode_chunk(events, effort="dense") -> bytes
    decode_chunk(data) -> Chunk      # .count .row(i) .rows(ordinals) .find(needle) .leaves(path)

How events are laid out
-----------------------
Every event is split into its skeleton (keys in order, nesting, the length of every list
that holds a dict or a list) and its leaves in document order. A leaf is a scalar (str,
int, float, bool, None) or a list of scalars of any length. Rows with the same skeleton
form a shape table with one column per leaf position. A skeleton that occurs once is not
worth a table: such rows are kept whole, one JSON document per line (the loose rows).

The columns of all tables that share a field path (the keys from the top, lists add
nothing) are one group, table after table, and a group is stored once. A column of scalar
lists is stored as two: its items, which join the group of its path, and its lengths, a
hidden group next to it. The canonical form of a group is its text: one JSON literal per
line, as `json.dumps(..., ensure_ascii=False)` writes it. A group is stored as that text,
as literals in a dictionary, or in a form that rebuilds the literals (numbers, strings of
a fixed shape); such a form is only written after the reader below has given exactly the
text back from it.

Bytes
-----
Two format versions are read; version 2 is the one that is written. Both begin with

    0   4  magic b"TGCK"
    4   1  format version (1 or 2)
    5   4  CRC-32 of every byte after this field

Numbers are little-endian. A group is stored as a node (below) whose bytes lie in three
areas: text (literals, one per line), aux (the bytes of numbers) and side (bytes that do
not compress: the packed characters of "h" nodes, stored as they are). A compressed
stream names its method: 0 stored, 1 zlib, 2 raw LZMA2 (parameter = log2 of the
dictionary size), 3 raw deflate (no header, no checksum of its own).

Version 2 is a head and streams that are decompressed one by one, when they are needed:

    9  10  the head: method u8, parameter u8, raw length u32, stored length u32
   19   .  the head, then the other streams one after another, then the side area

The head, once decompressed, is

    u32 length of the directory | directory | slots | aux area | text area

The directory is a JSON list:

    [row count,
     [rows of every table],
     [leaf positions of every table],
     rowmap,          ints in the aux area of the head: the table of every row (loose
                      rows: the number of tables), or null
     [[method, parameter, stored length, aux length, text length], ...],
                      the streams after the head: 1, 2, ...
     [[keys of the path, kind, value count, node, stream, text offset, aux offset,
       side offset], ...],
                      one per group, in canonical order: where its bytes start in the
                      areas of its stream and in the side area. A lengths group (kind 1)
                      has one more field: the item total of each of its list columns
     [loose row count, their stream, their byte length],
     slot width,      1, 2 or 4 bytes
     byte length of the aux area of the head,
     byte length of the side area]

The slots name the group of every leaf position, table after table, in a number of
`slot width` bytes each; a position that holds lists of scalars names its lengths group
(the values are in the group before it). The cells of one group are found by searching
these bytes for its number, so a reader of one field does not walk the tables. Stream 1
is a JSON list with the skeleton tokens of every table; only rows need it. Every further
stream is an aux area followed by a text area and holds whole groups, or the loose rows:

  * a group of at most `_INLINE` bytes (text and aux) is kept in the areas of the head;
  * a group of `_BUNDLE` bytes or more has a stream of its own;
  * the groups in between share a stream until it holds `_BUNDLE` bytes;
  * a group whose lines of text are mostly those of an earlier group (a field and its
    normalized copy) joins the stream of that group, where the two compress as one.

"dense" compresses a stream with deflate when that is within `_DEFLATE_WITHIN` of what
LZMA2 gives, which is read several times faster, and with LZMA2 otherwise; the head and
the loose rows, which most readers need, are always deflated. "fast" deflates lightly.
A writer can be told another share than `_DEFLATE_WITHIN` (`deflate_within` of
`encode_chunk`): a larger one gives chunks that are larger and read faster.

Version 1 is one stream for everything:

    9  10  main stream: method u8, parameter u8, raw length u32, stored length u32
   19  10  side stream: the same four fields
   29   .  the main stream, then the side stream

The main stream, once decompressed, is

    u32 length of the directory | directory | aux area | text area

with the directory

    [row count,
     [[rows, skeleton tokens, [item total of every scalar-list column]], ...],   tables
     loose row count,
     rowmap,          ints: the table of every row (loose rows: the number of tables), or null
     [node, ...],     one per group, in canonical order
     byte length of the loose rows,
     byte length of the aux area]

and the areas filled in directory order: the rowmap, then each group, then the loose rows.

Skeleton tokens, for a dict: each key (a string) followed by nothing (a scalar), 4 (a list
of scalars), 1 ... 0 (a dict) or 2 ... 0 (a list with a container in it); in such a list:
3 (a scalar), 4, 1 ... 0 or 2 ... 0. The top level is a dict whose closing 0 ends the list.

The canonical order of the groups is the sorted order of (path, kind), kind 0 for values
and 1 for lengths; inside a group the cells follow in (table, leaf position) order. A node
says how the values of a group, or of a part of one, are stored:

    ["t", bytes]            that many bytes of the text area, one literal per line
    ["c", node]             every value is the one value of the node
    ["d", distinct, mode, ints, node]
                            a dictionary: the node holds the distinct values in the order
                            of their first occurrence, and every value has a code: the
                            number of its distinct value (mode 0), or how many values back
                            the same value last was, 0 for a new one (mode 1)
    ["p", ints, [[count, node], ...]]
                            a partition: for every value the number of the node that holds
                            it; each node holds its values in their order
    ["h", marks, mask]      strings of one length. The mask is the string, with one of the
                            three marks at each position where the strings differ:
                              marks[0]  a hex digit 0-9a-f, 4 bits in the side stream
                              marks[1]  one of A-Z a-z 0-9 - _, 6 bits in the side stream
                              marks[2]  any ASCII character, a byte in the aux area
                            The characters of one position, of all strings, follow each
                            other. Side stream: the hex positions, two digits to a byte,
                            then the 6-bit positions, four to three bytes as in base64.
    ["n", form, how, ints]  numbers as integers. Forms: ["i"] whole numbers; ["f", digits]
                            decimals, times 10**digits; ["t", digits, mark, tail] strings
                            YYYY-MM-DD<mark>hh:mm:ss[.<digits>]<tail>, as 10**-digits
                            seconds since 1970. Kept as they are (how 0) or each minus
                            the one before it (how 1), zigzag coded.
    ["n", form, 2, ints, group, divisor]
                            each minus (the integer of that group // divisor); that group
                            is stored as numbers too and has the same cells
    ["e", group]            the values that group has in the tables of this one
    ["m", group, distinct, node]
                            the values follow from those of that group, a dictionary: the
                            node holds the value for every distinct value that group has
                            in the tables of this one, in the order of first occurrence

"e", "m" and the third kind of "n" name another group and are top-level nodes only. `ints`
is [width] for `width` bytes per number in the aux area, stored as byte planes (the low
byte of every number, then the next byte, ...), or [0, value] when all are equal. The
bytes of a node come before those of the nodes inside it.

The effort "fast" uses the forms that cost next to nothing to find ("e", "c", "d" with
mode 0 over text, "t") and light deflate; "dense" picks for every group the form that
weighs least.

Reading
-------
`decode_chunk` checks the checksum of the whole chunk, so damage anywhere is refused
there, and reads the head (version 1: decompresses everything and reads the directory).
Of a version 2 chunk nothing else is touched until it is needed: a group's layout, its
reader and its stream are made when a row, a search or `leaves` first asks for that
group, and a stream is decompressed once. `leaves(path)` so decompresses the streams of
that one field (and the loose rows, if there are any); `find` reads the text of every
group but no skeleton; rows read everything. `Chunk.opened()` lists the streams that
were decompressed so far.

`find(needle)` looks for the needle with `bytes.find` in the lowercased text of each
group (packed forms write their text out again, dictionaries search their distinct
values) and turns a hit into a row by counting newlines. A hit is checked against the
literal it is in, so the rows returned are those that hold the needle in a leaf, and no
others. `leaves(path)` gives the leaves of one field from its columns, without building
rows.
"""

from __future__ import annotations

import binascii
import functools
import json
import lzma
import re
import struct
import sys
import zlib
from array import array
from bisect import bisect_left, bisect_right
from collections import Counter
from itertools import accumulate, chain, islice, repeat
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

__all__ = ["encode_chunk", "decode_chunk", "Chunk"]

_MAGIC = b"TGCK"
_VERSION = 2                         # what `encode_chunk` writes; version 1 is read too
_HEAD = struct.Struct("<4sBI")       # magic, version, CRC-32 of the rest
_STREAM = struct.Struct("<BBII")     # method, parameter, raw length, stored length
_LENGTH = struct.Struct("<I")
_STORED, _DEFLATE, _LZMA, _RAW_DEFLATE = 0, 1, 2, 3
_EFFORTS = ("dense", "fast")
#: Version 2: a group whose text and aux bytes are at most this many is kept in the head,
#: which every reader of the chunk decompresses anyway.
_INLINE = 64
#: Version 2: groups share a stream until it holds this many bytes (text and aux, before
#: compression); a group with more than that has a stream of its own.
_BUNDLE = 1 << 16
#: Version 2: a stream is deflated when that is at most this share larger than LZMA2,
#: because deflate is read several times faster. It was 0.05 until 27 December 2026.
#: Against that, 0.30 stored 0.7% to 3.9% more on four sets of events and their searches
#: took 11% to 42% less time (bench/results/chunk-search-grouping.md).
_DEFLATE_WITHIN = 0.30
#: Version 2: the deflate level of "dense". Level 9 gave 0.06% smaller chunks for a
#: sixth more time in the write.
_DEFLATE_LEVEL = 6
#: Version 2: a group whose text is, to this share, lines that an earlier group has too
#: (a field and its normalized copy) goes into the stream of that group, where the two
#: compress as one. Asked of groups with at least `_KIN_BYTES` of text, on a sample of
#: `_KIN_LINES` lines.
_KIN = 0.5
_KIN_BYTES = 512
_KIN_LINES = 256

# Skeleton tokens as they are stored.
_END, _DICT, _LIST, _LEAF, _ITEMS = 0, 1, 2, 3, 4
# The same while events are split: objects, so that no key of an event can equal one.
_S_END, _S_DICT, _S_LIST, _S_LEAF, _S_ITEMS = object(), object(), object(), object(), object()
_STORED_TOKEN = {_S_END: _END, _S_DICT: _DICT, _S_LIST: _LIST, _S_LEAF: _LEAF, _S_ITEMS: _ITEMS}

_SCALARS = frozenset((str, int, float, bool, type(None)))
#: A skeleton with fewer rows than this has no table; its rows are kept whole.
_TABLE_ROWS = 2
#: Rows nested deeper than this are never kept whole: `json` reads documents recursively.
_LOOSE_DEPTH = 64
#: Nesting beyond this is taken for a structure that holds itself.
_DEPTH_LIMIT = 100000
_NEEDLE = re.compile(rb"[a-z0-9]+")
#: Strings of one shape get their random characters packed when this many have the shape
#: and the packed characters carry at least `_FIXED_BITS` bits; at most so many shapes.
_FIXED_ROWS = 32
_FIXED_BITS = 32
_FIXED_SHAPES = 16
#: A character position counts as random when it shows this share of the distinct
#: characters that a uniform choice from its alphabet would show in as many strings.
_RANDOM_SHARE = 0.75
_WORD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
_ALNUM_TO_NUL = str.maketrans(_WORD[:62], "\x00" * 62)
_WORD_TO_NUL = str.maketrans(_WORD, "\x00" * 64)
_HEX = frozenset("0123456789abcdef")
_TO_BASE64 = bytes.maketrans(b"-_", b"+/")
_FROM_BASE64 = bytes.maketrans(b"+/", b"-_")
_MARKS = "xyzwvu#*?!XYZWVU"
#: A dictionary with fewer distinct values than this, each used four times or more, is
#: taken without weighing it against the plain form.
_SMALL_DICT = 256
#: Whether a group follows from another one is first tried on this many values.
_PROBE = 512
_STAMP = re.compile(r'"\d{4}-\d\d-\d\d([Tt ])\d\d:\d\d:\d\d(?:\.(\d{1,9}))?'
                    r'([^"\\\d][^"\\]{0,11})?"')
_TYPECODE = dict((array(code).itemsize, code) for code in "QLIHB")
_BIG_ENDIAN = sys.byteorder == "big"
#: What a damaged chunk can raise while it is read; all of it is reported as ValueError.
_DAMAGE = (IndexError, KeyError, TypeError, AttributeError, OverflowError, RecursionError,
           struct.error, lzma.LZMAError, zlib.error, UnicodeError, EOFError)


# --------------------------------------------------------------------------- small helpers


def _dumps_lines(values: Sequence[Any]) -> str:
    """Scalars as text, one JSON literal per line. A literal never holds a raw newline."""
    return json.dumps(values, ensure_ascii=False, separators=("\n", ":"))[1:-1]


def _loads_lines(text: str) -> List[Any]:
    return json.loads("[" + text.replace("\n", ",") + "]")


def _to_bytes(text: str) -> bytes:
    return text.encode("utf-8", "surrogatepass")


def _to_text(data: bytes) -> str:
    return data.decode("utf-8", "surrogatepass")


def _guarded(method: Callable[..., Any]) -> Callable[..., Any]:
    """Report whatever a damaged chunk raises as a plain ValueError."""
    @functools.wraps(method)
    def call(*args: Any, **kwargs: Any) -> Any:
        try:
            return method(*args, **kwargs)
        except (ValueError,) + _DAMAGE as error:
            if type(error) is ValueError:
                raise
            raise ValueError("corrupt chunk: %s: %s" % (type(error).__name__, error))
    return call


def _size(value: Any) -> int:
    """A count or a length read from a directory."""
    if type(value) is not int or value < 0:
        raise ValueError("corrupt chunk: %r is not a size" % (value,))
    return value


# --------------------------------------------------------------------------- integers


def _ints_pack(values: Sequence[int]) -> Tuple[List[int], bytes]:
    """Non-negative integers below 2**64 as (ints entry, aux bytes)."""
    high = max(values)
    if high == min(values):
        return [0, high], b""
    width = 1 if high < 1 << 8 else 2 if high < 1 << 16 else 4 if high < 1 << 32 else 8
    numbers = array(_TYPECODE[width], values)
    if _BIG_ENDIAN:
        numbers.byteswap()
    raw = numbers.tobytes()
    return [width], b"".join([raw[plane::width] for plane in range(width)])


def _zigzag(values: Iterable[int]) -> List[int]:
    """Signed integers (within 63 bits) as non-negative ones, small ones staying small."""
    return [(value << 1) ^ (value >> 63) for value in values]


def _unzigzag(values: Iterable[int]) -> List[int]:
    return [(value >> 1) ^ -(value & 1) for value in values]


class _Ints(object):
    """A list of integers in the aux area, read when it is first needed."""

    __slots__ = ("count", "_source", "_start", "_width", "_same", "_values")

    def __init__(self, entry: Any, count: int, cursor: "_Cursor") -> None:
        if type(entry) is not list or not entry:
            raise ValueError("corrupt chunk: bad integer entry %r" % (entry,))
        self.count = count
        self._width = _size(entry[0])
        self._same = _size(entry[1]) if self._width == 0 else 0
        if self._width and self._width not in _TYPECODE:
            raise ValueError("corrupt chunk: integers of %d bytes" % self._width)
        self._source = cursor.source
        self._start = cursor.take("aux", self._width * count)
        self._values: Optional[List[int]] = None

    def values(self) -> List[int]:
        if self._values is None:
            count, width = self.count, self._width
            if width == 0:
                self._values = [self._same] * count
            else:
                raw = bytearray(width * count)
                at = self._start
                aux = self._source.aux
                for plane in range(width):
                    raw[plane::width] = aux[at:at + count]
                    at += count
                numbers = array(_TYPECODE[width])
                numbers.frombytes(bytes(raw))
                if _BIG_ENDIAN:
                    numbers.byteswap()
                self._values = numbers.tolist()
        return self._values


# --------------------------------------------------------------------------- skeletons


def _split(event: Dict[str, Any], tokens: List[Any], leaves: List[Any]) -> None:
    """Append the skeleton tokens and the leaves of one event. No recursion, so the depth
    of an event is not limited by the interpreter's stack."""
    add = tokens.append
    keep = leaves.append
    stack: List[Tuple[Any, bool]] = []
    items: Any = iter(event.items())
    keyed = True
    while True:
        for item in items:
            if keyed:
                add(item[0])
                value = item[1]
            else:
                value = item
            kind = type(value)
            if kind is dict:
                add(_S_DICT)
                stack.append((items, keyed))
                items = iter(value.items())
                keyed = True
                break
            if kind is list:
                for child in value:
                    inner = type(child)
                    if inner is dict or inner is list:
                        break
                else:
                    add(_S_ITEMS)
                    keep(value)
                    continue
                add(_S_LIST)
                stack.append((items, keyed))
                items = iter(value)
                keyed = False
                break
            if not keyed:
                add(_S_LEAF)
            keep(value)
        else:
            add(_S_END)
            if not stack:
                return
            items, keyed = stack.pop()
            continue
        if len(stack) > _DEPTH_LIMIT:
            raise ValueError("an event is nested deeper than %d levels" % _DEPTH_LIMIT)


def _stored_tokens(skeleton: Tuple[Any, ...]) -> List[Any]:
    """The tokens of a skeleton as the directory holds them."""
    out: List[Any] = []
    for token in skeleton:
        if type(token) is str:
            out.append(token)
        elif token in _STORED_TOKEN:
            out.append(_STORED_TOKEN[token])
        else:
            raise TypeError("the keys of an event must be str, got %s" % type(token).__name__)
    return out


def _depth(skeleton: Tuple[Any, ...]) -> int:
    depth = deepest = 1
    for token in skeleton:
        if token is _S_DICT or token is _S_LIST:
            depth += 1
            if depth > deepest:
                deepest = depth
        elif token is _S_END:
            depth -= 1
    return deepest


def _dotted(path: Tuple[str, ...]) -> Optional[str]:
    """The dotted field path of a leaf as `trailgrep.core.flatten` names it, or None when
    it names none (under a top-level `_all`, or with nothing but empty keys above)."""
    out = ""
    for key in path:
        if not out and key == "_all":
            return None
        out = key if not out else out + "." + key
    return out or None


class _Shape(object):
    """One skeleton: the path and kind of every leaf position, and how rows are rebuilt."""

    __slots__ = ("paths", "lists", "steps", "tops")

    def __init__(self, tokens: List[Any]) -> None:
        paths: List[Tuple[str, ...]] = []      # per leaf position: the keys above it
        lists: List[bool] = []                 # per leaf position: a list of scalars?
        # Per top-level key: what is under it (a leaf, a list of scalars, an object,
        # another list) and, for the first two, its leaf position.
        tops: Dict[str, Tuple[int, int]] = {}
        steps: List[Tuple[int, Any]] = []      # post-order: (0, position) (1, keys) (2, width)
        frames: List[Tuple[Optional[List[str]], int, Tuple[str, ...]]] = []
        keys: Optional[List[str]] = []         # of the open dict; None in a list
        width = 0                              # items of the open list so far
        path: Tuple[str, ...] = ()
        at, end = 0, len(tokens)
        closed = False
        while at < end:
            token = tokens[at]
            at += 1
            kind = type(token)
            here = path
            if kind is str:
                if keys is None:
                    raise ValueError("corrupt chunk: a key inside a list")
                keys.append(token)
                here = path + (token,)
                follower = tokens[at] if at < end else None
                if type(follower) is int and follower in (_DICT, _LIST, _ITEMS):
                    token = follower
                    at += 1
                else:
                    token = _LEAF
                if not frames:
                    tops[keys[-1]] = (token, len(paths))
            elif kind is not int or keys is not None and token != _END:
                raise ValueError("corrupt chunk: bad skeleton token %r" % (token,))
            else:
                width += 1
            if token == _LEAF or token == _ITEMS:
                steps.append((0, len(paths)))
                paths.append(here)
                lists.append(token == _ITEMS)
            elif token == _DICT or token == _LIST:
                frames.append((keys, width, path))
                keys, width, path = ([] if token == _DICT else None), 0, here
            elif token == _END:
                if keys is None:
                    steps.append((2, width - 1))
                else:
                    steps.append((1, tuple(keys)))
                if not frames:
                    closed = True
                    break
                keys, width, path = frames.pop()
            else:
                raise ValueError("corrupt chunk: bad skeleton token %r" % (token,))
        if not closed or at != end:
            raise ValueError("corrupt chunk: a skeleton that does not close")
        self.paths = paths
        self.lists = lists
        self.steps = steps
        self.tops = tops

    def assemble(self, columns: List[List[Any]], count: int) -> List[Any]:
        """`count` rows from one list of values per leaf position, built column-wise from
        the innermost containers outwards. Every container is a new object."""
        stack: List[List[Any]] = []
        for kind, what in self.steps:
            if kind == 0:
                stack.append(columns[what])
            elif kind == 1:
                width = len(what)
                if width:
                    parts = stack[-width:]
                    del stack[-width:]
                    stack.append(list(map(dict, map(zip, repeat(what), zip(*parts)))))
                else:
                    stack.append([{} for _ in range(count)])
            elif what:
                parts = stack[-what:]
                del stack[-what:]
                stack.append(list(map(list, zip(*parts))))
            else:
                stack.append([[] for _ in range(count)])
        return stack[0]


class _Table(object):
    """A shape table: a skeleton, its row count, and where its columns are stored."""

    __slots__ = ("shape", "rows", "totals", "sizes", "values", "lengths")

    def __init__(self, shape: _Shape, rows: int, totals: Optional[List[int]]) -> None:
        self.shape = shape
        self.rows = rows
        self.totals = totals
        # Per leaf position: the number of stored values, and (group, offset) of the
        # values and of the list lengths (None for a scalar position). Without totals
        # (a version 2 chunk keeps them with the groups) the caller fills in all three.
        self.sizes: List[int] = []
        if totals is not None:
            if len(totals) != sum(shape.lists):
                raise ValueError("corrupt chunk: a table with %d list totals" % len(totals))
            remaining = iter(totals)
            self.sizes = [next(remaining) if listed else rows for listed in shape.lists]
        self.values: List[Tuple[int, int]] = []
        self.lengths: List[Optional[Tuple[int, int]]] = []


class _Cells(object):
    """The layout of one group: which cells (table, leaf position) follow each other."""

    __slots__ = ("path", "hidden", "starts", "tables", "slots", "lengths", "listed", "places",
                 "count", "_held")

    def __init__(self, path: Tuple[str, ...], hidden: bool) -> None:
        self.path = path
        self.hidden = hidden            # list lengths, not values of the events
        self.starts: List[int] = []
        self.tables: List[int] = []
        self.slots: List[int] = []
        # Per cell: None for scalars; for a cell of scalar lists, where the lengths of
        # its lists start in the next group (the hidden one of the same path).
        self.lengths: List[Optional[int]] = []
        self.listed = False             # some cell holds lists of scalars
        # Version 2 only, per cell: its leaf position counted through all tables.
        self.places: List[int] = []
        self.count = 0
        self._held: Optional[Dict[int, Tuple[int, int]]] = None

    def add(self, table: int, slot: int, size: int, lengths: Optional[int] = None) -> int:
        start = self.count
        self.starts.append(start)
        self.tables.append(table)
        self.slots.append(slot)
        self.lengths.append(lengths)
        if lengths is not None:
            self.listed = True
        self.count += size
        return start

    def size(self, cell: int) -> int:
        """The number of values in one cell."""
        starts = self.starts
        return (starts[cell + 1] if cell + 1 < len(starts) else self.count) - starts[cell]

    def held(self) -> Dict[int, Tuple[int, int]]:
        """table -> (start, size) of the values the group has in it, tables ascending."""
        if self._held is None:
            held: Dict[int, Tuple[int, int]] = {}
            ends = self.starts[1:] + [self.count]
            for table, start, end in zip(self.tables, self.starts, ends):
                first = held[table][0] if table in held else start
                held[table] = (first, end - first)
            self._held = held
        return self._held


def _spans(other: _Cells, mine: _Cells) -> Optional[List[Tuple[int, int]]]:
    """Where `other` holds its values for the tables of `mine`: (start, size) per table.
    None unless it has, in each of those tables, as many values as `mine`."""
    there = other.held()
    spans = []
    for table, (_, size) in mine.held().items():
        span = there.get(table)
        if span is None or span[1] != size:
            return None
        spans.append(span)
    return spans


def _layout(tables: List[_Table]) -> List[_Cells]:
    """The groups of a chunk in canonical order; fills in where each table's columns are.
    The writer and the reader both derive the layout from the skeletons with this."""
    keys: Set[Tuple[Tuple[str, ...], int]] = set()
    for table in tables:
        for path, listed in zip(table.shape.paths, table.shape.lists):
            keys.add((path, 0))
            if listed:
                keys.add((path, 1))
    order = sorted(keys)
    number = dict((key, at) for at, key in enumerate(order))
    groups = [_Cells(path, kind == 1) for path, kind in order]
    for at, table in enumerate(tables):
        table.values = []
        table.lengths = []
        shape = table.shape
        for slot, path in enumerate(shape.paths):
            group = number[(path, 0)]
            if shape.lists[slot]:
                beside = number[(path, 1)]          # always the group after `group`
                lengths = groups[beside].add(at, slot, table.rows)
                table.lengths.append((beside, lengths))
                table.values.append((group, groups[group].add(at, slot, table.sizes[slot],
                                                              lengths)))
            else:
                table.lengths.append(None)
                table.values.append((group, groups[group].add(at, slot, table.sizes[slot])))
    return groups


# --------------------------------------------------------------------------- reading: nodes


class _Source(object):
    """The decompressed areas that columns are read from: text, aux and side. `sizes`
    has their lengths. Version 1 has one of these for the whole chunk."""

    __slots__ = ("text", "aux", "side", "sizes", "_low")

    def __init__(self, text: bytes, aux: bytes, side: bytes) -> None:
        self.text = text
        self.aux = aux
        self.side = side
        self.sizes = {"text": len(text), "aux": len(aux), "side": len(side)}
        self._low: Optional[bytes] = None

    def low(self) -> bytes:
        """The text area with ASCII letters lowercased; other bytes are untouched."""
        if self._low is None:
            self._low = self.text.lower()
        return self._low


class _Blob(object):
    """The bytes of a version 2 chunk: where each of its streams is, and its side area.
    A stream is decompressed when it is first read; `opened` lists those that were."""

    __slots__ = ("data", "streams", "opened", "side_size", "_side_at", "_side")

    def __init__(self, data: bytes, streams: List[Tuple[int, int, int, int, int]],
                 side_at: int, side_size: int) -> None:
        self.data = data
        self.streams = streams          # (method, parameter, offset, stored length, raw length)
        self.opened: List[int] = []
        self.side_size = side_size
        self._side_at = side_at
        self._side: Optional[bytes] = None

    def read(self, number: int) -> bytes:
        """The decompressed bytes of one stream."""
        method, parameter, offset, stored, raw = self.streams[number]
        self.opened.append(number)
        return _unpack_stream(method, parameter, self.data[offset:offset + stored], raw)

    def side(self) -> bytes:
        if self._side is None:
            self._side = self.data[self._side_at:self._side_at + self.side_size]
        return self._side


class _Stream(object):
    """The areas of one stream of a version 2 chunk, as a `_Source`: the aux area, then
    the text area. They are decompressed when one of them is first read; the side area
    is that of the chunk."""

    __slots__ = ("sizes", "_blob", "_number", "_text", "_aux", "_low")

    def __init__(self, blob: _Blob, number: int, aux: int, text: int) -> None:
        self.sizes = {"text": text, "aux": aux, "side": blob.side_size}
        self._blob = blob
        self._number = number
        self._text: Optional[bytes] = None
        self._aux: Optional[bytes] = None
        self._low: Optional[bytes] = None

    def fill(self, raw: bytes) -> None:
        """Take the decompressed bytes of the stream."""
        aux = self.sizes["aux"]
        if len(raw) != aux + self.sizes["text"]:
            raise ValueError("corrupt chunk: a stream of %d bytes, expected %d"
                             % (len(raw), aux + self.sizes["text"]))
        self._aux = raw[:aux]
        self._text = raw[aux:]

    @property
    def text(self) -> bytes:
        if self._text is None:
            self.fill(self._blob.read(self._number))
        return self._text  # type: ignore[return-value]

    @property
    def aux(self) -> bytes:
        if self._aux is None:
            self.fill(self._blob.read(self._number))
        return self._aux  # type: ignore[return-value]

    @property
    def side(self) -> bytes:
        return self._blob.side()

    def low(self) -> bytes:
        """The text area with ASCII letters lowercased; other bytes are untouched."""
        if self._low is None:
            self._low = self.text.lower()
        return self._low


class _Cursor(object):
    """Read positions in the three areas of a source while a directory is walked."""

    __slots__ = ("source", "at")

    def __init__(self, source: Any, text: int = 0, aux: int = 0, side: int = 0) -> None:
        self.source = source
        self.at = {"text": text, "aux": aux, "side": side}

    def take(self, area: str, size: int) -> int:
        start = self.at[area]
        if size < 0 or start < 0 or start + size > self.source.sizes[area]:
            raise ValueError("corrupt chunk: the %s area is too short" % area)
        self.at[area] = start + size
        return start

    def finish(self) -> None:
        for area, at in self.at.items():
            if at != self.source.sizes[area]:
                raise ValueError("corrupt chunk: %d unused bytes in the %s area"
                                 % (self.source.sizes[area] - at, area))


class _Lazy(object):
    """A list whose items are made when they are first asked for."""

    __slots__ = ("_items", "_make")

    def __init__(self, size: int, make: Callable[[int], Any]) -> None:
        self._items: List[Any] = [None] * size
        self._make = make

    def __len__(self) -> int:
        return len(self._items)

    def __getitem__(self, at: int) -> Any:
        item = self._items[at]
        if item is None:
            self._items[at] = False                 # being made
            try:
                item = self._make(at)
            finally:
                self._items[at] = None
            self._items[at] = item
        elif item is False:
            raise ValueError("corrupt chunk: a group that is given by itself")
        return item


def _holds(text: bytes, low: bytes, first: int, stop: int, needle: bytes) -> bool:
    """Does the literal in text[first:stop], whose lowercased form holds the needle, hold
    it in its value? The needle is letters and digits, so it can only be wrong where the
    literal is not the value: `null`, and a string with an escape in it."""
    if text[first] == 0x22:
        if low.find(b"\\", first, stop) < 0:
            return True
        value = json.loads(_to_text(text[first:stop]))
        return needle in _to_bytes(value).lower()
    return text[first:stop] != b"null"


def _row_holds(text: bytes, low: bytes, first: int, stop: int, needle: bytes) -> bool:
    """The same question for a whole row on a line, which has keys and escapes in it too:
    ask the row itself."""
    return _leaf_holds(json.loads(_to_text(text[first:stop])), needle)


def _hit_lines(text: bytes, low: bytes, start: int, end: int, needle: bytes,
               holds: Callable[[bytes, bytes, int, int, bytes], bool] = _holds) -> List[int]:
    """The lines of text[start:end] (0-based, ascending) that hold the needle in a leaf."""
    hits: List[int] = []
    at = low.find(needle, start, end)
    line, mark = 0, start
    while at >= 0:
        line += low.count(b"\n", mark, at)
        mark = at
        stop = low.find(b"\n", at, end)
        if stop < 0:
            stop = end
        first = low.rfind(b"\n", start, at) + 1 or start
        if holds(text, low, first, stop, needle):
            hits.append(line)
        at = low.find(needle, stop, end)
    return hits


class _Lines(object):
    """A column as JSON literals, one per line of some buffer. `_where` and `_lowered`
    say where the lines are; the rest is the same for every node that holds text."""

    __slots__ = ("count", "_values", "_lines")

    def __init__(self, count: int) -> None:
        self.count = count
        self._values: Optional[List[Any]] = None
        self._lines: Optional[List[bytes]] = None

    def _where(self) -> Tuple[bytes, int, int]:
        raise NotImplementedError

    def _lowered(self) -> bytes:
        raise NotImplementedError

    def values(self) -> List[Any]:
        if self._values is None:
            text, start, end = self._where()
            values = _loads_lines(_to_text(text[start:end]))
            if len(values) != self.count:
                raise ValueError("corrupt chunk: a column of %d values, expected %d"
                                 % (len(values), self.count))
            self._values = values
        return self._values

    def pick(self, indices: Sequence[int]) -> List[Any]:
        if self._values is not None or len(indices) * 4 > self.count:
            values = self.values()
            return [values[index] for index in indices]
        if self._lines is None:
            text, start, end = self._where()
            lines = text[start:end].split(b"\n") if self.count else []
            if len(lines) != self.count:
                raise ValueError("corrupt chunk: a column of %d lines, expected %d"
                                 % (len(lines), self.count))
            self._lines = lines
        lines = self._lines
        return [json.loads(_to_text(lines[index])) for index in indices]

    def find(self, needle: bytes) -> List[int]:
        text, start, end = self._where()
        return _hit_lines(text, self._lowered(), start, end, needle)


class _Text(_Lines):
    """Lines of the text area."""

    __slots__ = ("_source", "_start", "_end")

    def __init__(self, entry: List[Any], count: int, cursor: _Cursor) -> None:
        _Lines.__init__(self, count)
        size = _size(entry[1])
        self._source = cursor.source
        self._start = cursor.take("text", size)
        self._end = self._start + size

    def _where(self) -> Tuple[bytes, int, int]:
        return self._source.text, self._start, self._end

    def _lowered(self) -> bytes:
        return self._source.low()


class _Built(_Lines):
    """Lines that are stored in a packed form: `_make` writes them out again, once."""

    __slots__ = ("_buffer", "_low")

    def __init__(self, count: int) -> None:
        _Lines.__init__(self, count)
        self._buffer: Optional[bytes] = None
        self._low: Optional[bytes] = None

    def _make(self) -> bytes:
        raise NotImplementedError

    def _where(self) -> Tuple[bytes, int, int]:
        if self._buffer is None:
            self._buffer = self._make()
        return self._buffer, 0, len(self._buffer)

    def _lowered(self) -> bytes:
        if self._low is None:
            self._low = self._where()[0].lower()
        return self._low


class _Fixed(_Built):
    """Strings of one length that differ only at some character positions. The mask is
    the string with a mark at each such position; the three marks say where the
    characters of the position are kept, for all strings together:

        marks[0]  hex digits, 4 bits each, in the side stream
        marks[1]  characters of A-Z a-z 0-9 - _, 6 bits each, in the side stream
        marks[2]  characters as they are, in the aux area

    Position by position: the hex positions first, then the 6-bit ones (each run padded
    to whole bytes), and the aux ones on their own."""

    __slots__ = ("_source", "_marks", "_mask", "_side", "_aux")

    def __init__(self, entry: List[Any], count: int, cursor: _Cursor) -> None:
        _Built.__init__(self, count)
        marks, mask = entry[1], entry[2]
        if type(marks) is not str or type(mask) is not str or len(marks) != 3 \
                or not mask.isascii():
            raise ValueError("corrupt chunk: bad mask %r" % (entry,))
        self._source = cursor.source
        self._marks = marks
        self._mask = mask
        self._side = cursor.take("side", sum(self._sizes()))
        self._aux = cursor.take("aux", mask.count(marks[2]) * count)

    def _sizes(self) -> Tuple[int, int]:
        """Bytes of the side stream that hold the hex digits and the 6-bit characters."""
        count, mask, marks = self.count, self._mask, self._marks
        return (mask.count(marks[0]) * count + 1) // 2, (mask.count(marks[1]) * count + 3) // 4 * 3

    def _make(self) -> bytes:
        count, mask, marks = self.count, self._mask, self._marks
        if not count:
            return b""
        width = len(mask) + 3                       # quote, the string, quote, newline
        hexes, words = self._sizes()
        side = self._source.side
        digits = side[self._side:self._side + hexes].hex().encode("ascii")
        letters = binascii.b2a_base64(side[self._side + hexes:self._side + hexes + words],
                                      newline=False).translate(_FROM_BASE64)
        text = bytearray(width * count)
        quotes = b'"' * count
        text[0::width] = quotes
        text[width - 2::width] = quotes
        text[width - 1::width] = b"\n" * count
        digit = letter = 0
        aux = self._aux
        for position, char in enumerate(mask, 1):
            if char == marks[0]:
                text[position::width] = digits[digit:digit + count]
                digit += count
            elif char == marks[1]:
                text[position::width] = letters[letter:letter + count]
                letter += count
            elif char == marks[2]:
                text[position::width] = self._source.aux[aux:aux + count]
                aux += count
            else:
                text[position::width] = char.encode("ascii") * count
        return bytes(text[:-1])


def _days_of(year: int, month: int, day: int) -> int:
    """Days from 1970-01-01 to a date of the proleptic Gregorian calendar."""
    if month <= 2:
        year -= 1
    era = year // 400
    of_era = year - era * 400
    of_year = (153 * (month + (9 if month <= 2 else -3)) + 2) // 5 + day - 1
    return era * 146097 + of_era * 365 + of_era // 4 - of_era // 100 + of_year - 719468


def _date_of(days: int) -> Tuple[int, int, int]:
    """The date that many days after 1970-01-01."""
    days += 719468
    era = days // 146097
    of_era = days - era * 146097
    year_of_era = (of_era - of_era // 1460 + of_era // 36524 - of_era // 146096) // 365
    of_year = of_era - (365 * year_of_era + year_of_era // 4 - year_of_era // 100)
    turned = (5 * of_year + 2) // 153
    month = turned + 3 if turned < 10 else turned - 9
    return year_of_era + era * 400 + (1 if month <= 2 else 0), month, \
        of_year - (153 * turned + 2) // 5 + 1


def _spell(form: List[Any], numbers: Sequence[int]) -> str:
    """The literals of integers kept in one of three forms:
    ["i"]                      whole numbers: 12
    ["f", digits]              decimals, the integer is the value times 10**digits: 1.25
    ["t", digits, mark, tail]  timestamps, the integer counts 10**-digits seconds from
                               1970: "2026-12-20T10:00:00.250Z" (mark "T", tail "Z")
    """
    kind = form[0]
    if kind == "i":
        return "\n".join(map(str, numbers))
    digits = form[1]
    if type(digits) is not int or not 0 <= digits <= 18:
        raise ValueError("corrupt chunk: bad number form %r" % (form,))
    scale = 10 ** digits
    if kind == "f":
        return _dumps_lines([number / scale for number in numbers])
    if kind != "t" or type(form[2]) is not str or type(form[3]) is not str:
        raise ValueError("corrupt chunk: bad number form %r" % (form,))
    if not numbers:
        return ""
    mark, tail = form[2], form[3] + '"'
    if digits:
        seconds, parts = zip(*map(divmod, numbers, repeat(scale)))
    else:
        seconds = numbers
    heads = {}
    for second in set(seconds):
        days, rest = divmod(second, 86400)
        heads[second] = '"%04d-%02d-%02d%s%02d:%02d:%02d' % (
            _date_of(days) + (mark, rest // 3600, rest % 3600 // 60, rest % 60))
    starts = map(heads.__getitem__, seconds)
    if digits:
        fractions = map(("%%0%dd" % digits).__mod__, parts)
        return "\n".join(map("".join, zip(starts, repeat("."), fractions, repeat(tail))))
    return "\n".join(map("".join, zip(starts, repeat(tail))))


class _Seq(_Built):
    """Numbers kept as integers (see `_spell`), stored as they are (0), as the
    difference to the number before (1), or as the difference to the numbers of
    another group divided by a power of ten (2)."""

    __slots__ = ("base", "_form", "_how", "_stored", "_divisor", "_other", "_numbers")

    def __init__(self, entry: List[Any], count: int, cursor: _Cursor) -> None:
        _Built.__init__(self, count)
        self._form = entry[1]
        self._how = entry[2]
        if type(self._form) is not list or not self._form or self._how not in (0, 1, 2):
            raise ValueError("corrupt chunk: bad number node %r" % (entry[:3],))
        self._stored = _Ints(entry[3], count, cursor)
        self.base: Optional[int] = None
        self._divisor = 1
        if self._how == 2:
            self.base = _size(entry[4])
            self._divisor = _size(entry[5])
            if not self._divisor:
                raise ValueError("corrupt chunk: a division by zero")
        self._other: Optional["_Seq"] = None
        self._numbers: Optional[List[int]] = None

    def bind(self, other: Any) -> None:
        if not isinstance(other, _Seq) or other.count != self.count:
            raise ValueError("corrupt chunk: numbers that lean on a group that has none")
        self._other = other

    def numbers(self) -> List[int]:
        if self._numbers is None:
            numbers = _unzigzag(self._stored.values())
            if self._how == 1:
                numbers = list(accumulate(numbers))
            elif self._how == 2:
                divisor = self._divisor
                there = self._other.numbers()  # type: ignore[union-attr]
                numbers = [other // divisor + own for other, own in zip(there, numbers)]
            self._numbers = numbers
        return self._numbers

    def _make(self) -> bytes:
        return _to_bytes(_spell(self._form, self.numbers()))

    def values(self) -> List[Any]:
        """Whole numbers are their own values; the other forms are read from their text."""
        if self._values is None and self._form == ["i"]:
            self._values = self.numbers()
        return _Lines.values(self)

    def pick(self, indices: Sequence[int]) -> List[Any]:
        """A few values are spelled on their own; the whole column is not written out."""
        if self._values is not None or len(indices) * 4 > self.count:
            return _Lines.pick(self, indices)
        numbers = self.numbers()
        return _loads_lines(_spell(self._form, [numbers[index] for index in indices]))

    def find(self, needle: bytes) -> List[int]:
        """Nothing is written out for a needle with a letter that no literal of this
        form has: digits apart, a number has the letters of a float's text and a
        timestamp those of its mark and its tail."""
        letters = b"einfaty"
        if self._form[0] == "t":
            letters = _to_bytes(self._form[2] + self._form[3]).lower()
        elif self._form[0] == "i":
            letters = b""
        if not set(needle) <= set(b"0123456789" + letters):
            return []
        return _Lines.find(self, needle)


class _Const(object):
    """Every value is the same one."""

    __slots__ = ("count", "_one", "_values")

    def __init__(self, entry: List[Any], count: int, cursor: _Cursor) -> None:
        self.count = count
        self._one = _node(entry[1], 1, cursor)
        self._values: Optional[List[Any]] = None

    def values(self) -> List[Any]:
        if self._values is None:
            self._values = self._one.values() * self.count
        return self._values

    def pick(self, indices: Sequence[int]) -> List[Any]:
        return self._one.values() * len(indices)

    def find(self, needle: bytes) -> List[int]:
        return list(range(self.count)) if self._one.find(needle) else []


class _Dict(object):
    """A code per value and the distinct values, numbered as they first occur. Codes
    are those numbers (mode 0), or say how many values back the same value last was,
    0 for a new one (mode 1)."""

    __slots__ = ("count", "_size", "_mode", "_stored", "_distinct", "_codes", "_values")

    def __init__(self, entry: List[Any], count: int, cursor: _Cursor) -> None:
        self.count = count
        self._size = _size(entry[1])
        self._mode = entry[2]
        if self._mode not in (0, 1):
            raise ValueError("corrupt chunk: dictionary mode %r" % (self._mode,))
        self._stored = _Ints(entry[3], count, cursor)
        self._distinct = _node(entry[4], self._size, cursor)
        self._codes: Optional[List[int]] = None
        self._values: Optional[List[Any]] = None

    def codes(self) -> List[int]:
        if self._codes is None:
            codes = self._stored.values()
            if self._mode == 1:
                steps, codes, new = codes, [], 0
                add = codes.append
                for at, back in enumerate(steps):
                    if not back:
                        add(new)
                        new += 1
                    elif back > at:
                        raise ValueError("corrupt chunk: a value before the first one")
                    else:
                        add(codes[at - back])
            if codes and max(codes) >= self._size:
                raise ValueError("corrupt chunk: a code outside its dictionary")
            self._codes = codes
        return self._codes

    def values(self) -> List[Any]:
        if self._values is None:
            self._values = list(map(self._distinct.values().__getitem__, self.codes()))
        return self._values

    def pick(self, indices: Sequence[int]) -> List[Any]:
        codes = self.codes()
        return self._distinct.pick([codes[index] for index in indices])

    def find(self, needle: bytes) -> List[int]:
        hits = self._distinct.find(needle)
        if not hits:
            return []
        wanted = set(hits)
        return [index for index, code in enumerate(self.codes()) if code in wanted]


class _Map(_Dict):
    """Values that follow from those of a dictionary group: where that group repeats a
    value, this one repeats its own. The node holds the value of this group for every
    distinct value the other group has in the tables of this one, in the order in which
    they first occur there. Bound to the other group after all groups are read."""

    __slots__ = ("base", "_other", "_spans")

    def __init__(self, entry: List[Any], count: int, cursor: _Cursor) -> None:
        self.count = count
        self.base = _size(entry[1])
        self._size = _size(entry[2])
        self._distinct = _node(entry[3], self._size, cursor)
        self._other: Optional[_Dict] = None
        self._spans: List[Tuple[int, int]] = []
        self._codes: Optional[List[int]] = None
        self._values: Optional[List[Any]] = None

    def bind(self, other: Any, spans: List[Tuple[int, int]]) -> None:
        if type(other) is not _Dict:
            raise ValueError("corrupt chunk: a group follows one that is no dictionary")
        self._other = other
        self._spans = spans

    def codes(self) -> List[int]:
        if self._codes is None:
            other = self._other
            codes = other.codes()  # type: ignore[union-attr]
            size = other._size  # type: ignore[union-attr]
            if len(codes) != self.count:           # the other group has more tables
                codes, size = _first_codes(codes, self._spans)
            if size != self._size:
                raise ValueError("corrupt chunk: %d values for %d distinct ones"
                                 % (self._size, size))
            self._codes = codes
        return self._codes


def _first_codes(values: Sequence[Any], spans: List[Tuple[int, int]]) -> Tuple[List[int], int]:
    """The values in the spans, numbered by first occurrence: (a number per value, how
    many distinct values there are)."""
    number: Dict[Any, int] = {}
    codes = [number.setdefault(value, len(number))
             for start, size in spans for value in values[start:start + size]]
    return codes, len(number)


class _Part(object):
    """Values dealt out to several nodes; a selector names the node of each value."""

    __slots__ = ("count", "_selector", "_parts", "_values", "_places", "_rows")

    def __init__(self, entry: List[Any], count: int, cursor: _Cursor) -> None:
        self.count = count
        self._selector = _Ints(entry[1], count, cursor)
        self._parts = [_node(node, _size(size), cursor) for size, node in entry[2]]
        if sum(part.count for part in self._parts) != count:
            raise ValueError("corrupt chunk: parts that do not add up")
        self._values: Optional[List[Any]] = None
        self._places: Optional[List[int]] = None     # per value: its index in its part
        self._rows: List[List[int]] = []             # per part: the indexes of its values

    def _deal(self) -> List[int]:
        selector = self._selector.values()
        if self._places is None:
            rows: List[List[int]] = [[] for _ in self._parts]
            places = []
            for index, which in enumerate(selector):
                mine = rows[which]
                places.append(len(mine))
                mine.append(index)
            if [len(mine) for mine in rows] != [part.count for part in self._parts]:
                raise ValueError("corrupt chunk: a selector that does not fit its parts")
            self._places, self._rows = places, rows
        return selector

    def values(self) -> List[Any]:
        if self._values is None:
            selector = self._deal()
            feeds = [iter(part.values()) for part in self._parts]
            self._values = [next(feeds[which]) for which in selector]
        return self._values

    def pick(self, indices: Sequence[int]) -> List[Any]:
        selector = self._deal()
        places = self._places
        asked: Dict[int, List[int]] = {}
        for index in indices:
            asked.setdefault(selector[index], []).append(places[index])  # type: ignore[index]
        feeds = dict((which, iter(self._parts[which].pick(wanted)))
                     for which, wanted in asked.items())
        return [next(feeds[selector[index]]) for index in indices]

    def find(self, needle: bytes) -> List[int]:
        out: List[int] = []
        for which, part in enumerate(self._parts):
            hits = part.find(needle)
            if hits:
                self._deal()
                mine = self._rows[which]
                out.extend([mine[hit] for hit in hits])
        out.sort()
        return out


class _Same(object):
    """The values another group has in the tables of this one. Bound after all groups are
    read: `spans` are (start in the other group, length), one per table, in order."""

    __slots__ = ("count", "base", "_other", "_spans", "_starts", "_values")

    def __init__(self, entry: List[Any], count: int, cursor: _Cursor) -> None:
        self.count = count
        self.base = _size(entry[1])
        self._other: Any = None
        self._spans: List[Tuple[int, int]] = []
        self._starts: List[int] = []
        self._values: Optional[List[Any]] = None

    def bind(self, other: Any, spans: List[Tuple[int, int]]) -> None:
        self._other = other
        self._spans = spans
        self._starts = [0] + list(accumulate(size for _, size in spans))
        if self._starts[-1] != self.count:
            raise ValueError("corrupt chunk: a group repeats %d values, expected %d"
                             % (self._starts[-1], self.count))

    def values(self) -> List[Any]:
        if self._values is None:
            values = self._other.values()
            if self.count != len(values):
                out: List[Any] = []
                for start, size in self._spans:
                    out.extend(values[start:start + size])
                values = out
            self._values = values
        return self._values

    def pick(self, indices: Sequence[int]) -> List[Any]:
        starts, spans = self._starts, self._spans
        there = []
        for index in indices:
            span = bisect_right(starts, index) - 1
            there.append(spans[span][0] + index - starts[span])
        return self._other.pick(there)

    def translate(self, hits: List[int]) -> List[int]:
        """Indexes into the other group (ascending) as indexes into this one. A search
        asks the other group once and translates for every group that repeats it."""
        out: List[int] = []
        if hits:
            for (start, size), mine in zip(self._spans, self._starts):
                first = bisect_left(hits, start)
                last = bisect_left(hits, start + size)
                out.extend([hit - start + mine for hit in hits[first:last]])
        return out


_NODES: Dict[str, Any] = {"t": _Text, "c": _Const, "d": _Dict, "e": _Same, "h": _Fixed,
                          "m": _Map, "n": _Seq, "p": _Part}


def _node(entry: Any, count: int, cursor: _Cursor) -> Any:
    """The reader of one directory node that holds `count` values."""
    if type(entry) is not list or not entry or type(entry[0]) is not str \
            or entry[0] not in _NODES:
        raise ValueError("corrupt chunk: unknown column node %r" % (entry,))
    return _NODES[entry[0]](entry, count, cursor)


# --------------------------------------------------------------------------- reading: rows


def _leaf_holds(value: Any, needle: bytes) -> bool:
    """Does a decoded value hold the needle in one of its leaves? (The slow, plain way.)"""
    stack = [value]
    while stack:
        item = stack.pop()
        kind = type(item)
        if kind is dict:
            stack.extend(item.values())
        elif kind is list:
            stack.extend(item)
        elif kind is str:
            if needle in _to_bytes(item).lower():
                return True
        elif item is not None and needle in json.dumps(item).lower().encode("ascii"):
            return True
    return False


def _leaves_at(value: Any, path: str, wanted: str, out: List[Any]) -> None:
    """Append the leaves of `value` that `trailgrep.core.flatten` files under `wanted`.
    `path` is where `value` is. None is no leaf, and neither is anything under a
    top-level `_all` or with nothing but empty keys above it. A dict is only walked
    into under a key that can lead to `wanted`."""
    if type(value) is dict:
        for key, child in value.items():
            if path:
                here = path + "." + key
            elif key == "_all":
                continue
            else:
                here = key
            size = len(here)
            if not size or wanted.startswith(here) and (len(wanted) == size
                                                        or wanted[size] == "."):
                _leaves_at(child, here, wanted, out)
    elif type(value) is list:
        for child in value:
            _leaves_at(child, path, wanted, out)
    elif value is not None and path and path == wanted:
        out.append(value)


class _Loose(object):
    """The rows that are kept whole, one JSON document per line of the text area."""

    __slots__ = ("count", "_source", "_start", "_end", "_lines", "_parsed")

    def __init__(self, size: int, count: int, cursor: _Cursor) -> None:
        self.count = count
        self._source = cursor.source
        self._start = cursor.take("text", size)
        self._end = self._start + size
        self._lines: Optional[List[bytes]] = None
        self._parsed: Optional[List[Any]] = None

    def rows(self, picked: Optional[Sequence[int]] = None) -> List[Any]:
        """All loose rows, or those at the given indexes; parsed anew at every call."""
        if picked is None:
            rows = _loads_lines(_to_text(self._source.text[self._start:self._end]))
            if len(rows) != self.count:
                raise ValueError("corrupt chunk: %d loose rows, expected %d"
                                 % (len(rows), self.count))
            return rows
        if self._lines is None:
            self._lines = self._source.text[self._start:self._end].split(b"\n")
        return [json.loads(_to_text(self._lines[index])) for index in picked]

    def leaves(self, path: str) -> List[List[Any]]:
        """Per loose row: the leaves of one dotted field path, as new lists. The rows
        are parsed once for this and kept; they are never handed out."""
        if self._parsed is None:
            self._parsed = self.rows()
        found = []
        for row in self._parsed:
            leaves: List[Any] = []
            _leaves_at(row, "", path, leaves)
            found.append(leaves)
        return found

    def find(self, needle: bytes) -> List[int]:
        source = self._source
        return _hit_lines(source.text, source.low(), self._start, self._end, needle, _row_holds)


class Chunk(object):
    """A decoded chunk. Columns are decoded when a row or a search first needs them; in
    a version 2 chunk the bytes they are in are decompressed then, too.

    `count` is the number of rows. A `Chunk` is used from one thread.
    """

    def __init__(self, count: int, paths: List[Tuple[Tuple[str, ...], bool]],
                 table_rows: List[int], tables: Any, cells: Any, nodes: Any,
                 rowmap: Optional[_Ints], loose: Optional[_Loose],
                 blob: Optional[_Blob] = None) -> None:
        self.count = count
        self._paths = paths                # per group: its keys, and whether it is hidden
        self._table_rows = table_rows
        # Lists in a version 1 chunk; in version 2 each item is made when it is asked for.
        self._tables = tables
        self._cells = cells
        self._nodes = nodes
        self._rowmap = rowmap
        self._loose = loose
        self._blob = blob
        self._ordinals: Optional[List[List[int]]] = None   # per table (loose last): its rows
        self._places: Optional[List[int]] = None           # per row: its index in its table
        self._owners: Optional[List[int]] = None           # per row: its table
        self._filed: Optional[List[int]] = None            # per row: see `_in_rows`
        self._ends: Dict[Tuple[int, int], List[int]] = {}  # per list column: item ends per row
        self._fields: Optional[Dict[str, List[int]]] = None  # dotted path -> its groups
        self._hits: Dict[bytes, Dict[int, List[int]]] = {}  # per needle: `_group_hits`

    # ------------------------------------------------------------------ streams

    @property
    def streams(self) -> int:
        """How many separately compressed streams the chunk has (1 in version 1)."""
        return len(self._blob.streams) if self._blob is not None else 1

    def opened(self) -> List[int]:
        """The streams that were decompressed so far, in that order. Stream 0 is the
        head, which `decode_chunk` reads; a version 1 chunk is one stream."""
        return list(self._blob.opened) if self._blob is not None else [0]

    # ------------------------------------------------------------------ rows

    @_guarded
    def _map_rows(self) -> None:
        tables = len(self._table_rows)
        ordinals: List[List[int]] = [[] for _ in range(tables + 1)]
        if self._rowmap is None:
            owners = [0] * self.count
            ordinals[0] = list(range(self.count))
        else:
            owners = self._rowmap.values()
            for ordinal, owner in enumerate(owners):
                ordinals[owner].append(ordinal)
        expected = list(self._table_rows)
        expected.append(self._loose.count if self._loose is not None else 0)
        if [len(rows) for rows in ordinals] != expected:
            raise ValueError("corrupt chunk: the rows do not add up to the tables")
        self._owners, self._ordinals = owners, ordinals

    def _rows_of(self, table: int) -> List[int]:
        if self._ordinals is None:
            self._map_rows()
        return self._ordinals[table]  # type: ignore[index]

    def _in_rows(self, filed: List[Any]) -> List[Any]:
        """Things that are listed table after table (the rows of table 0 in their
        order, then those of table 1, ..., the loose rows last), in the order of the
        rows of the chunk."""
        if len(filed) != self.count:
            raise ValueError("corrupt chunk: %d rows by table, expected %d"
                             % (len(filed), self.count))
        if self._rowmap is None:
            if len(self._table_rows) + (self._loose is not None) > 1:
                raise ValueError("corrupt chunk: the rows do not add up to the tables")
            return filed                        # one table, or loose rows only
        if self._filed is None:
            sizes = list(self._table_rows)
            sizes.append(self._loose.count if self._loose is not None else 0)
            free = [0] + list(accumulate(sizes))    # per table: the next place to give
            ends = free[1:]
            places: List[int] = []
            add = places.append
            for owner in self._rowmap.values():
                add(free[owner])
                free[owner] += 1
            if free[:-1] != ends:
                raise ValueError("corrupt chunk: the rows do not add up to the tables")
            self._filed = places
        return list(map(filed.__getitem__, self._filed))

    def _item_ends(self, at: int, slot: int, group: int, offset: int, total: int) -> List[int]:
        """For the column of scalar lists at one leaf position of a table: where the
        items of each row end. `group` and `offset` say where its lengths are, `total`
        how many items it has."""
        ends = self._ends.get((at, slot))
        if ends is None:
            rows = self._table_rows[at]
            lengths = self._nodes[group].values()[offset:offset + rows]
            ends = list(accumulate(lengths))
            if (ends[-1] if ends else 0) != total or (lengths and min(lengths) < 0):
                raise ValueError("corrupt chunk: list lengths do not add up")
            self._ends[(at, slot)] = ends
        return ends

    def _columns(self, at: int, picked: Optional[List[int]]) -> List[List[Any]]:
        """One list of leaves per leaf position of a table, for all its rows or for the
        rows `picked` (indexes into the table). Lists of scalars are new lists."""
        table = self._tables[at]
        columns: List[List[Any]] = []
        for slot, (group, offset) in enumerate(table.values):
            node = self._nodes[group]
            beside = table.lengths[slot]
            if beside is None:
                if picked is None:
                    columns.append(node.values()[offset:offset + table.rows])
                else:
                    columns.append(node.pick([offset + index for index in picked]))
                continue
            ends = self._item_ends(at, slot, beside[0], beside[1], table.sizes[slot])
            if picked is None:
                items = iter(node.values()[offset:offset + table.sizes[slot]])
                columns.append([list(islice(items, end - start))
                                for start, end in zip(chain((0,), ends), ends)])
            else:
                spans = [(ends[index - 1] if index else 0, ends[index]) for index in picked]
                wanted = [offset + item for start, end in spans for item in range(start, end)]
                items = iter(node.pick(wanted))
                columns.append([list(islice(items, end - start)) for start, end in spans])
        return columns

    def row(self, ordinal: int) -> Dict[str, Any]:
        """The row with this ordinal (0-based), as a new object."""
        return self.rows((ordinal,))[0]

    def rows(self, ordinals: Optional[Iterable[int]] = None) -> List[Dict[str, Any]]:
        """All rows in order, or the rows with the given ordinals in the given order.
        Every row is a new object that the caller may change."""
        if ordinals is None:
            return self._all_rows()
        wanted = list(ordinals)
        for ordinal in wanted:
            if type(ordinal) is not int or not 0 <= ordinal < self.count:
                raise IndexError("no row %r in a chunk of %d rows" % (ordinal, self.count))
        return self._some_rows(wanted)

    @_guarded
    def _all_rows(self) -> List[Dict[str, Any]]:
        tables = len(self._table_rows)
        if tables == 1 and self._loose is None:
            return self._tables[0].shape.assemble(self._columns(0, None), self.count)
        out: List[Any] = [None] * self.count
        for at in range(tables):
            table = self._tables[at]
            built = table.shape.assemble(self._columns(at, None), table.rows)
            for ordinal, row in zip(self._rows_of(at), built):
                out[ordinal] = row
        if self._loose is not None:
            for ordinal, row in zip(self._rows_of(tables), self._loose.rows()):
                out[ordinal] = row
        return out

    @_guarded
    def _some_rows(self, wanted: List[int]) -> List[Dict[str, Any]]:
        if self._ordinals is None:
            self._map_rows()
        if self._places is None:
            places: List[int] = [0] * self.count
            for rows in self._ordinals:  # type: ignore[union-attr]
                for place, ordinal in enumerate(rows):
                    places[ordinal] = place
            self._places = places
        owners, places = self._owners, self._places
        asked: Dict[int, List[int]] = {}        # table -> positions in `wanted`
        for position, ordinal in enumerate(wanted):
            asked.setdefault(owners[ordinal], []).append(position)  # type: ignore[index]
        out: List[Any] = [None] * len(wanted)
        for at, positions in asked.items():
            picked = [places[wanted[position]] for position in positions]  # type: ignore[index]
            if at == len(self._table_rows):
                built = self._loose.rows(picked)  # type: ignore[union-attr]
            else:
                table = self._tables[at]
                built = table.shape.assemble(self._columns(at, picked), len(picked))
            for position, row in zip(positions, built):
                out[position] = row
        return out

    # ------------------------------------------------------------------ search

    @_guarded
    def find(self, needle: bytes) -> List[int]:
        """The ordinals (ascending, each once) of the rows that hold `needle` in a leaf.

        `needle` is lowercase ASCII letters and digits. A string leaf holds it when it is
        in the string with A-Z lowercased; a number or a boolean when it is in its JSON
        text (`12`, `0.5`, `true`). The contract is that of a pre-filter (no row that
        holds the needle is missing); as written, no other row is returned either,
        except that `NaN` and `Infinity` are searched in lowercase.
        """
        found: Set[int] = set()
        hits_of = self._group_hits(needle)
        nodes = self._nodes
        for number, (_, hidden) in enumerate(self._paths):
            if hidden:
                continue
            node = nodes[number]
            if isinstance(node, _Same):
                # The same values, but maybe in other rows: lists can be cut differently.
                hits = node.translate(hits_of[node.base])
            else:
                hits = hits_of[number]
            if hits:
                self._rows_hit(number, hits, found.add)
        if self._loose is not None:
            rows = self._rows_of(len(self._table_rows))
            found.update(rows[line] for line in self._loose.find(needle))
        return sorted(found)

    def top_keys(self) -> Set[str]:
        """The top-level keys of the rows that are kept by column (not of loose rows)."""
        return set([path[0] if path else "" for path, _ in self._paths])

    def loose_rows(self) -> List[int]:
        """The rows that are not kept by column: `holders` gives no leaf of theirs."""
        return list(self._rows_of(len(self._table_rows))) if self._loose is not None else []

    def fields(self) -> List[str]:
        """The dotted paths of the fields that the rows kept by column have leaves
        under: every path `leaves` finds something for in those rows. The fields of
        loose rows are not among them."""
        if self._fields is None:
            self._fields = self._by_field()
        return list(self._fields)

    @_guarded
    def top_values(self, name: str) -> Tuple[Dict[int, List[Any]], List[int], List[int]]:
        """What the rows kept by column have under the top-level key `name`, without
        building the rows: for each row where it is a list of scalars, that list as it
        is stored (a new one; it can be empty); the rows where it is a list with
        objects or lists inside; and the rows where it is anything else (a scalar,
        nothing, an object). A row without the key is in none of the three, and
        neither is a loose row."""
        lists: Dict[int, List[Any]] = {}
        nested: List[int] = []
        other: List[int] = []
        for at in range(len(self._table_rows)):
            table = self._tables[at]
            top = table.shape.tops.get(name)
            if top is None:
                continue
            kind, slot = top
            rows = self._rows_of(at)
            if kind == _LIST:
                nested.extend(rows)
            elif kind != _ITEMS:
                other.extend(rows)
            else:
                group, offset = table.values[slot]
                beside = table.lengths[slot]
                if beside is None:
                    raise ValueError("corrupt chunk: a list without its lengths")
                size = table.sizes[slot]
                ends = self._item_ends(at, slot, beside[0], beside[1], size)
                items = iter(self._nodes[group].values()[offset:offset + size])
                for ordinal, start, end in zip(rows, chain((0,), ends), ends):
                    lists[ordinal] = list(islice(items, end - start))
        return lists, nested, other

    def _group_hits(self, needle: bytes) -> Dict[int, List[int]]:
        """For every group that holds values of its own: which of them hold the needle
        (ascending indexes into the group). Kept for the last few needles, because one
        search asks first for the rows and then for the values."""
        if not isinstance(needle, bytes) or _NEEDLE.fullmatch(needle) is None:
            raise ValueError("a needle is lowercase ASCII letters and digits, got %r" % (needle,))
        found = self._hits.get(needle)
        if found is None:
            found = {}
            nodes = self._nodes
            for number, (_, hidden) in enumerate(self._paths):
                if hidden:
                    continue
                node = nodes[number]
                base = node.base if isinstance(node, _Same) else number
                if base not in found:
                    found[base] = nodes[base].find(needle)
            if len(self._hits) >= 8:
                self._hits.clear()
            self._hits[needle] = found
        return found

    @_guarded
    def holders(self, needles: Sequence[bytes]
                ) -> List[Tuple[Tuple[str, ...], List[Any], List[int]]]:
        """The leaves that hold every one of the needles, as `find` reads "hold": for
        each group of values that has such leaves, the keys the leaves are under (from
        the top of the event down), the leaves, and for each of them the row it is in.
        The leaves of loose rows are not given, so this never names every such leaf of
        a chunk that has loose rows: it is for a search that can take a row from one
        leaf and reads the rows it could not take that way.
        """
        if not needles:
            raise ValueError("no needle")
        # The longest needle is in the fewest leaves: the columns are asked for that
        # one, and the leaves they give are asked for the others.
        ordered = sorted(dict.fromkeys(needles), key=len, reverse=True)
        first = self._group_hits(ordered[0])
        others = ordered[1:]
        for needle in others:
            if not isinstance(needle, bytes) or _NEEDLE.fullmatch(needle) is None:
                raise ValueError("a needle is lowercase ASCII letters and digits, got %r"
                                 % (needle,))
        every: Dict[int, Tuple[List[int], List[Any]]] = {}
        held: Dict[Any, bool] = {}
        out: List[Tuple[Tuple[str, ...], List[Any], List[int]]] = []
        nodes = self._nodes
        for number, (path, hidden) in enumerate(self._paths):
            if hidden:
                continue
            node = nodes[number]
            base = node.base if isinstance(node, _Same) else number
            found = every.get(base)
            if found is None:
                source = nodes[base]
                hits = first[base]
                leaves = source.pick(hits) if hits else []
                if others and hits:
                    kept_hits, kept_leaves = [], []
                    for hit, leaf in zip(hits, leaves):
                        key = leaf if type(leaf) is str else (type(leaf).__name__, repr(leaf))
                        holds = held.get(key)
                        if holds is None:
                            holds = True
                            for needle in others:
                                if not _leaf_holds(leaf, needle):
                                    holds = False
                                    break
                            held[key] = holds
                        if holds:
                            kept_hits.append(hit)
                            kept_leaves.append(leaf)
                    hits, leaves = kept_hits, kept_leaves
                found = every[base] = (hits, leaves)
            hits, leaves = found
            if not hits:
                continue
            if isinstance(node, _Same):
                # The same values in other places: the leaves are asked for again.
                hits = node.translate(hits)
                if not hits:
                    continue
                leaves = node.pick(hits)
            rows: List[int] = []
            self._rows_hit(number, hits, rows.append)
            out.append((path, leaves, rows))
        return out

    def _rows_hit(self, number: int, hits: List[int], add: Callable[[int], Any]) -> None:
        """Give `add` the row of each of the values `hits` (ascending indexes into the
        group `number`), in that order."""
        cells = self._cells[number]
        starts = cells.starts
        cell = -1
        limit = 0
        rows: List[int] = []
        ends: Optional[List[int]] = None
        start = 0
        for hit in hits:
            if hit >= limit:
                cell = bisect_right(starts, hit) - 1
                start = starts[cell]
                limit = starts[cell + 1] if cell + 1 < len(starts) else cells.count
                at = cells.tables[cell]
                rows = self._rows_of(at)
                beside = cells.lengths[cell]
                ends = None if beside is None else self._item_ends(
                    at, cells.slots[cell], number + 1, beside, limit - start)
            if ends is None:
                add(rows[hit - start])
            else:
                add(rows[bisect_right(ends, hit - start)])

    # ------------------------------------------------------------------ leaves of a field

    def _by_field(self) -> Dict[str, List[int]]:
        """The groups of values of every dotted field path, in canonical order."""
        fields: Dict[str, List[int]] = {}
        for number, (path, hidden) in enumerate(self._paths):
            if hidden:
                continue
            if path and path[0] and path[0] != "_all":
                dotted: Optional[str] = ".".join(path)       # what `_dotted` gives here
            else:
                dotted = _dotted(path)
            if dotted is not None:
                found = fields.get(dotted)
                if found is None:
                    fields[dotted] = [number]
                else:
                    found.append(number)
        return fields

    @_guarded
    def leaves(self, path: str) -> Optional[List[List[Any]]]:
        """For every row, in order, the leaves of the field `path`, exactly as
        `trailgrep.core.flatten.flatten(row).get(path, [])` gives them, without building
        the rows. Every inner list is a new one. Never None in this version: every
        path can be answered from the columns (loose rows are parsed). Only the groups
        of this path are decoded, and in a version 2 chunk only their streams read."""
        if self._fields is None:
            self._fields = self._by_field()
        numbers = self._fields.get(path, ())
        tables = len(self._table_rows)
        if len(numbers) == 1:
            cells = self._cells[numbers[0]]
            if not cells.listed and len(set(cells.tables)) == len(cells.tables):
                return self._in_rows(self._scalars_of(numbers[0], cells, path))
        # Per table that has the field: (leaf position, group, cell of the group).
        held: Dict[int, List[Tuple[int, int, int]]] = {}
        for number in numbers:
            cells = self._cells[number]
            for cell, at in enumerate(cells.tables):
                found = held.get(at)
                if found is None:
                    held[at] = [(cells.slots[cell], number, cell)]
                else:
                    found.append((cells.slots[cell], number, cell))
        filed: List[Any] = []
        for at in range(tables):
            filed.extend(self._field_of(at, held.get(at, ())))
        if self._loose is not None:
            filed.extend(self._loose.leaves(path))
        return self._in_rows(filed)

    @_guarded
    def stamps(self, path: str) -> Optional[Tuple[List[int], Tuple[int, str], Tuple[int, str]]]:
        """For a field that every row has as one timestamp, all in one spelling: the
        whole number each is stored as, in the order of the rows, and the smallest and
        the largest of those numbers, each with the timestamp it stands for. A number
        counts a fixed part of a second from 1970, by the digits of the timestamp as
        written, so the numbers and the instants differ by a factor and a constant.
        None for every other field; `leaves` has its values. No timestamp but those
        two is spelled out for this."""
        if self._fields is None:
            self._fields = self._by_field()
        numbers = self._fields.get(path, ())
        if len(numbers) != 1 or self._loose is not None or not self.count:
            return None
        cells = self._cells[numbers[0]]
        if cells.listed or len(cells.tables) != len(self._table_rows) \
                or len(set(cells.tables)) != len(cells.tables):
            return None
        node = self._nodes[numbers[0]]
        if not isinstance(node, _Seq) or node._form[0] != "t":
            return None
        found = node.numbers()
        if len(found) != cells.count:
            raise ValueError("corrupt chunk: a column of %d values, expected %d"
                             % (len(found), cells.count))
        low, high = min(found), max(found)
        texts = _loads_lines(_spell(node._form, [low, high]))
        return self._in_rows(found), (low, texts[0]), (high, texts[1])

    def _scalars_of(self, number: int, cells: _Cells, path: str) -> List[List[Any]]:
        """The leaves of a field that is one scalar in each table that has it, table
        after table: the values of its one group as they stand, each in a list."""
        values = self._nodes[number].values()
        if len(values) != cells.count:
            raise ValueError("corrupt chunk: a column of %d values, expected %d"
                             % (len(values), cells.count))
        if None in values:
            leaves = [[value] if value is not None else [] for value in values]
        else:
            leaves = list(map(list, zip(values)))
        tables = len(self._table_rows)
        if len(cells.tables) != tables:
            # Some tables do not have the field: their rows have no leaves.
            filed: List[Any] = []
            held = dict(zip(cells.tables, cells.starts))
            for at, rows in enumerate(self._table_rows):
                start = held.get(at)
                if start is None:
                    filed.extend([[] for _ in range(rows)])
                else:
                    filed.extend(leaves[start:start + rows])
            leaves = filed
        if self._loose is not None:
            leaves.extend(self._loose.leaves(path))
        return leaves

    def _field_of(self, at: int, slots: Sequence[Tuple[int, int, int]]) -> List[List[Any]]:
        """Per row of a table: the leaves at some of its leaf positions, None left out.
        `slots` are (leaf position, group, cell of the group)."""
        rows = self._table_rows[at]
        if not slots:
            return [[] for _ in range(rows)]
        parts: List[List[Any]] = []
        for slot, number, cell in sorted(slots):
            cells = self._cells[number]
            offset = cells.starts[cell]
            values = self._nodes[number].values()
            beside = cells.lengths[cell]
            if beside is not None:
                ends = self._item_ends(at, slot, number + 1, beside, cells.size(cell))
                parts.append([values[offset + start:offset + end]
                              for start, end in zip(chain((0,), ends), ends)])
            elif len(slots) == 1:
                return [[value] if value is not None else []
                        for value in values[offset:offset + rows]]
            else:
                parts.append([[value] for value in values[offset:offset + rows]])
        if len(parts) == 1:
            merged = parts[0]
        else:
            merged = [list(chain.from_iterable(lists)) for lists in zip(*parts)]
        return [[leaf for leaf in leaves if leaf is not None] if None in leaves else leaves
                for leaves in merged]


# --------------------------------------------------------------------------- reading: bytes


def _unpack_stream(method: int, parameter: int, data: bytes, raw: int) -> bytes:
    if method == _STORED:
        out = data
    elif method == _DEFLATE:
        engine = zlib.decompressobj()
        out = engine.decompress(data, raw + 1)
    elif method == _RAW_DEFLATE:
        out = zlib.decompressobj(-15).decompress(data, raw + 1)
    elif method == _LZMA:
        if not 12 <= parameter <= 32:
            raise ValueError("corrupt chunk: an LZMA dictionary of 2**%d bytes" % parameter)
        filters = [{"id": lzma.FILTER_LZMA2, "dict_size": min(1 << parameter, (1 << 32) - 1)}]
        out = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=filters).decompress(data, raw + 1)
    else:
        raise ValueError("corrupt chunk: unknown compression method %d" % method)
    if len(out) != raw:
        raise ValueError("corrupt chunk: a stream of %d bytes, expected %d" % (len(out), raw))
    return out


@_guarded
def decode_chunk(data: bytes) -> Chunk:
    """Read the bytes `encode_chunk` wrote, in either format version. The checksum of
    the whole chunk is checked here. Of a version 2 chunk only the head is decompressed
    here; a column, and the stream it is in, is read when it is first asked for. Raises
    ValueError for bytes that are not a chunk, are cut short or are damaged."""
    data = bytes(data)
    if len(data) < _HEAD.size + _STREAM.size or data[:4] != _MAGIC:
        raise ValueError("not a chunk: no %r magic" % _MAGIC)
    _, version, checksum = _HEAD.unpack_from(data)
    if version not in (1, _VERSION):
        raise ValueError("a chunk of format version %d; this code reads versions 1 and %d"
                         % (version, _VERSION))
    if zlib.crc32(data[_HEAD.size:]) != checksum:
        raise ValueError("corrupt chunk: the checksum does not match")
    return _decode_one(data) if version == 1 else _decode_two(data)


def _decode_one(data: bytes) -> Chunk:
    """A version 1 chunk: both streams are decompressed and the whole layout is read."""
    head = _HEAD.size + 2 * _STREAM.size
    if len(data) < head:
        raise ValueError("corrupt chunk: %d bytes are no version 1 chunk" % len(data))
    method, parameter, raw, stored = _STREAM.unpack_from(data, _HEAD.size)
    side_method, side_parameter, side_raw, side_stored = _STREAM.unpack_from(
        data, _HEAD.size + _STREAM.size)
    if head + stored + side_stored != len(data):
        raise ValueError("corrupt chunk: %d bytes, the header says %d"
                         % (len(data), head + stored + side_stored))
    main = _unpack_stream(method, parameter, data[head:head + stored], raw)
    side = _unpack_stream(side_method, side_parameter, data[head + stored:], side_raw)
    if len(main) < _LENGTH.size:
        raise ValueError("corrupt chunk: no directory")
    size = _LENGTH.unpack_from(main)[0]
    start = _LENGTH.size + size
    if start > len(main):
        raise ValueError("corrupt chunk: a directory of %d bytes" % size)
    directory = json.loads(_to_text(main[_LENGTH.size:start]))
    if type(directory) is not list or len(directory) != 7:
        raise ValueError("corrupt chunk: bad directory")
    count, table_entries, loose_count, rowmap_entry, node_entries, loose_size, aux_size = directory
    aux_end = start + _size(aux_size)
    if aux_end > len(main):
        raise ValueError("corrupt chunk: an aux area of %d bytes" % aux_size)
    source = _Source(main[aux_end:], main[start:aux_end], side)
    tables = [_Table(_Shape(tokens), _size(rows), [_size(total) for total in totals])
              for rows, tokens, totals in table_entries]
    if sum(table.rows for table in tables) + _size(loose_count) != _size(count):
        raise ValueError("corrupt chunk: the tables do not add up to %d rows" % count)
    cells = _layout(tables)
    if len(node_entries) != len(cells):
        raise ValueError("corrupt chunk: %d column groups, the skeletons need %d"
                         % (len(node_entries), len(cells)))
    cursor = _Cursor(source)
    rowmap = _Ints(rowmap_entry, count, cursor) if rowmap_entry is not None else None
    nodes = [_node(entry, group.count, cursor) for entry, group in zip(node_entries, cells)]
    loose = _Loose(_size(loose_size), loose_count, cursor) if loose_count else None
    cursor.finish()
    for number, node in enumerate(nodes):
        if isinstance(node, (_Same, _Map)):
            _bind(number, node, nodes, cells)
        elif isinstance(node, _Seq) and node.base is not None:
            if node.base >= len(nodes) or node.base == number:
                raise ValueError("corrupt chunk: group %d leans on group %r" % (number, node.base))
            node.bind(nodes[node.base])
    return Chunk(count, [(group.path, group.hidden) for group in cells],
                 [table.rows for table in tables], tables, cells, nodes, rowmap, loose)


def _bind(number: int, node: Any, nodes: Any, cells: Any) -> None:
    """Tell a node that takes its values from another group where that group holds the
    tables of this one."""
    base = node.base
    if base >= len(nodes) or base == number or isinstance(nodes[base], _Same) \
            or isinstance(node, _Same) and cells[base].hidden != cells[number].hidden:
        raise ValueError("corrupt chunk: group %d is given by group %r" % (number, base))
    spans = _spans(cells[base], cells[number])
    if spans is None:
        raise ValueError("corrupt chunk: group %d is given by a group without its tables"
                         % number)
    node.bind(nodes[base], spans)


class _Head(object):
    """What the head of a version 2 chunk says about its groups and tables, and the
    makers of what a `Chunk` asks for: the layout of a group, the reader of its column
    and a table. Each is made when it is first needed, from the head alone; only a
    table needs another stream, the one with the skeletons."""

    def __init__(self, sources: List[_Stream], records: List[Any],
                 paths: List[Tuple[Tuple[str, ...], bool]], table_rows: List[int],
                 widths: List[int], slots: bytes, width: int) -> None:
        self._sources = sources
        self._records = records
        self.paths = paths
        self.table_rows = table_rows
        self._firsts = [0] + list(accumulate(widths))   # per table: its first leaf position
        self._slots = slots
        self._width = width
        self._entries: Optional[List[int]] = None
        self._skeletons: Optional[List[Any]] = None
        self.cells = _Lazy(len(records), self._make_cells)
        self.nodes = _Lazy(len(records), self._make_node)
        self.tables = _Lazy(len(table_rows), self._make_table)

    def _where(self, number: int) -> List[int]:
        """The leaf positions, counted through all tables, whose entry names the group
        `number`, ascending. The entries are searched as bytes."""
        slots, width = self._slots, self._width
        pattern = number.to_bytes(width, "little")
        out: List[int] = []
        at = slots.find(pattern)
        if width == 1:
            while at >= 0:
                out.append(at)
                at = slots.find(pattern, at + 1)
            return out
        while at >= 0:
            if at % width:
                at = slots.find(pattern, at + 1)
            else:
                out.append(at // width)
                at = slots.find(pattern, at + width)
        return out

    def _make_cells(self, number: int) -> _Cells:
        path, hidden = self.paths[number]
        record = self._records[number]
        cells = _Cells(path, hidden)
        firsts, rows = self._firsts, self.table_rows
        own = self._where(number)
        listed: List[int] = []
        if not hidden and number + 1 < len(self.paths) and self.paths[number + 1] == (path, True):
            listed = self._where(number + 1)
        if not listed:
            for place in own:
                table = bisect_right(firsts, place) - 1
                cells.add(table, place - firsts[table], rows[table])
            cells.places = own
        else:
            # Scalars and lists of scalars under one path: the cells follow each other
            # by leaf position, and the lengths of a list cell are in the next group.
            totals = self._records[number + 1][8]
            if type(totals) is not list or len(totals) != len(listed):
                raise ValueError("corrupt chunk: %d list totals for %d list columns"
                                 % (len(totals), len(listed)))
            merged = sorted([(place, -1) for place in own]
                            + [(place, which) for which, place in enumerate(listed)])
            beside = 0
            for place, which in merged:
                table = bisect_right(firsts, place) - 1
                if which < 0:
                    cells.add(table, place - firsts[table], rows[table])
                else:
                    cells.add(table, place - firsts[table], _size(totals[which]), beside)
                    beside += rows[table]
            cells.places = [place for place, _ in merged]
        if cells.count != record[2]:
            raise ValueError("corrupt chunk: group %d has %d values, the head says %r"
                             % (number, cells.count, record[2]))
        return cells

    def _make_node(self, number: int) -> Any:
        record = self._records[number]
        source = self._sources[_size(record[4])]
        cursor = _Cursor(source, _size(record[5]), _size(record[6]), _size(record[7]))
        for area, at in cursor.at.items():
            if at > source.sizes[area]:
                raise ValueError("corrupt chunk: group %d starts beyond the %s area"
                                 % (number, area))
        node = _node(record[3], _size(record[2]), cursor)
        if isinstance(node, (_Same, _Map)):
            _bind(number, node, self.nodes, self.cells)
        elif isinstance(node, _Seq) and node.base is not None:
            if node.base >= len(self.nodes) or node.base == number:
                raise ValueError("corrupt chunk: group %d leans on group %r" % (number, node.base))
            node.bind(self.nodes[node.base])
        return node

    def _make_table(self, at: int) -> _Table:
        if self._skeletons is None:
            skeletons = json.loads(_to_text(self._sources[1].text))
            if type(skeletons) is not list or len(skeletons) != len(self.table_rows):
                raise ValueError("corrupt chunk: the skeletons do not fit the tables")
            self._skeletons = skeletons
        if self._entries is None:
            entries = array(_TYPECODE[self._width])
            entries.frombytes(self._slots)
            if _BIG_ENDIAN:
                entries.byteswap()
            self._entries = entries.tolist()
        shape = _Shape(self._skeletons[at])
        first = self._firsts[at]
        if len(shape.paths) != self._firsts[at + 1] - first:
            raise ValueError("corrupt chunk: a skeleton with %d leaf positions, the head says %d"
                             % (len(shape.paths), self._firsts[at + 1] - first))
        table = _Table(shape, self.table_rows[at], None)
        paths = self.paths
        for slot, path in enumerate(shape.paths):
            place = first + slot
            listed = shape.lists[slot]
            number = self._entries[place] - 1 if listed else self._entries[place]
            if number < 0 or number + listed >= len(paths) or paths[number] != (path, False) \
                    or listed and paths[number + 1] != (path, True):
                raise ValueError("corrupt chunk: leaf position %d of table %d is not in "
                                 "the group of its path" % (slot, at))
            cells = self.cells[number]
            cell = bisect_left(cells.places, place)
            if cell >= len(cells.places) or cells.places[cell] != place \
                    or listed != (cells.lengths[cell] is not None):
                raise ValueError("corrupt chunk: leaf position %d of table %d is not in "
                                 "the group of its path" % (slot, at))
            table.values.append((number, cells.starts[cell]))
            table.sizes.append(cells.size(cell))
            table.lengths.append((number + 1, cells.lengths[cell]) if listed else None)
        return table


def _decode_two(data: bytes) -> Chunk:
    """A version 2 chunk: the head is decompressed and read; everything else waits."""
    method, parameter, raw, stored = _STREAM.unpack_from(data, _HEAD.size)
    start = _HEAD.size + _STREAM.size
    if start + stored > len(data):
        raise ValueError("corrupt chunk: a head of %d bytes in %d" % (stored, len(data)))
    main = _unpack_stream(method, parameter, data[start:start + stored], raw)
    if len(main) < _LENGTH.size:
        raise ValueError("corrupt chunk: no directory")
    size = _LENGTH.unpack_from(main)[0]
    at = _LENGTH.size + size
    if at > len(main):
        raise ValueError("corrupt chunk: a directory of %d bytes" % size)
    directory = json.loads(_to_text(main[_LENGTH.size:at]))
    if type(directory) is not list or len(directory) != 10:
        raise ValueError("corrupt chunk: bad directory")
    count, table_rows, widths, rowmap_entry, stream_entries, records, loose_entry, width, \
        aux_size, side_size = directory
    if type(table_rows) is not list or type(widths) is not list or type(records) is not list \
            or len(widths) != len(table_rows) or width not in (1, 2, 4) \
            or len(records) > 1 << (8 * width) or type(loose_entry) is not list \
            or len(loose_entry) != 3 or type(stream_entries) is not list:
        raise ValueError("corrupt chunk: bad directory")
    for number in chain(table_rows, widths, loose_entry, (count, aux_size, side_size)):
        _size(number)
    loose_count, loose_stream, loose_size = loose_entry
    if sum(table_rows) + loose_count != count:
        raise ValueError("corrupt chunk: the tables do not add up to %d rows" % count)
    slots_end = at + sum(widths) * width
    aux_end = slots_end + aux_size
    if aux_end > len(main):
        raise ValueError("corrupt chunk: a head of %d bytes, its areas need %d"
                         % (len(main), aux_end))
    # The streams follow the head, one after the other, and the side area follows them.
    streams = [(method, parameter, start, stored, raw)]
    sizes = [(aux_size, len(main) - aux_end)]
    offset = start + stored
    for entry in stream_entries:
        if type(entry) is not list or len(entry) != 5:
            raise ValueError("corrupt chunk: bad stream entry %r" % (entry,))
        streams.append((entry[0], entry[1], offset, _size(entry[2]),
                        _size(entry[3]) + _size(entry[4])))
        sizes.append((entry[3], entry[4]))
        offset += entry[2]
    if offset + side_size != len(data):
        raise ValueError("corrupt chunk: %d bytes, the head says %d"
                         % (len(data), offset + side_size))
    if len(streams) < 2:
        raise ValueError("corrupt chunk: no stream of skeletons")
    blob = _Blob(data, streams, offset, side_size)
    sources = [_Stream(blob, number, aux, text) for number, (aux, text) in enumerate(sizes)]
    sources[0].fill(main[slots_end:])
    blob.opened.append(0)
    paths = []
    for record in records:
        if type(record) is not list or len(record) != 9 - (not record[1]) \
                or type(record[0]) is not list:
            raise ValueError("corrupt chunk: bad group entry %r" % (record,))
        paths.append((tuple(record[0]), record[1] == 1))
    head = _Head(sources, records, paths, table_rows, widths, main[at:slots_end], width)
    rowmap = _Ints(rowmap_entry, count, _Cursor(sources[0])) if rowmap_entry is not None else None
    loose = None
    if loose_count:
        loose = _Loose(loose_size, loose_count, _Cursor(sources[loose_stream]))
    return Chunk(count, paths, table_rows, head.tables, head.cells, head.nodes, rowmap, loose,
                 blob)


# --------------------------------------------------------------------------- writing


class _Pack(object):
    """What one node adds to a chunk: its directory entry and its bytes per area."""

    __slots__ = ("entry", "text", "aux", "side", "_weight")

    def __init__(self, entry: List[Any], text: bytes = b"", aux: bytes = b"",
                 side: bytes = b"") -> None:
        self.entry = entry
        self.text = [text] if text else []
        self.aux = [aux] if aux else []
        self.side = [side] if side else []
        self._weight: Optional[int] = None

    def then(self, child: "_Pack") -> None:
        """Take the bytes of a node that the directory lists inside this one."""
        self.text.extend(child.text)
        self.aux.extend(child.aux)
        self.side.extend(child.side)

    def weight(self) -> int:
        """About how many bytes this will add to the chunk. Only used to choose between
        forms: what compresses is weighed with zlib, the side stream counts in full."""
        if self._weight is None:
            self._weight = len(zlib.compress(b"".join(self.text + self.aux), 6)) \
                + sum(map(len, self.side))
        return self._weight


def _pack_text(text: str) -> _Pack:
    data = _to_bytes(text)
    return _Pack(["t", len(data)], text=data)


def _pack_const(line: str) -> _Pack:
    one = _pack_text(line)
    pack = _Pack(["c", one.entry])
    pack.then(one)
    return pack


def _random(kinds: Set[str], alphabet: int, rows: int) -> bool:
    """Do the distinct characters at one position of `rows` strings look like a uniform
    choice from an alphabet of that size?"""
    return len(kinds) >= _RANDOM_SHARE * alphabet * (1.0 - (1.0 - 1.0 / alphabet) ** rows)


def _pack_shape(shape: str, members: List[str]) -> Optional[_Pack]:
    """The node for strings of one shape (the literal with a NUL for every character
    of `_WORD`), or None when its random positions carry too few bits."""
    width, rows = len(shape), len(members)
    joined = "".join(members)
    mask: List[Any] = []
    planes: Tuple[List[str], List[str], List[str]] = ([], [], [])
    for at in range(1, width - 1):
        if shape[at] != "\x00":
            mask.append(shape[at])
            continue
        plane = joined[at::width]
        kinds = set(plane)
        if len(kinds) == 1:
            mask.append(plane[0])
            continue
        if kinds <= _HEX:
            kind = 0 if _random(kinds, 16, rows) else 2
        else:
            kind = 1 if _random(kinds, 64, rows) else 2
        mask.append(kind)
        planes[kind].append(plane)
    marks = [mark for mark in _MARKS if mark not in mask][:3]
    if 4 * len(planes[0]) + 6 * len(planes[1]) < _FIXED_BITS or len(marks) < 3:
        return None
    digits = "".join(planes[0])
    letters = "".join(planes[1])
    side = bytes.fromhex(digits + "0" * (len(digits) % 2)) + binascii.a2b_base64(
        (letters + "A" * (-len(letters) % 4)).encode("ascii").translate(_TO_BASE64))
    return _Pack(["h", "".join(marks), "".join(marks[char] if type(char) is int else char
                                               for char in mask)],
                 aux="".join(planes[2]).encode("ascii"), side=side)


def _pack_fixed(lines: List[str], wide: bool = False) -> Optional[_Pack]:
    """Strings with random characters (hashes, UUIDs, tokens, ids with a prefix) with
    those characters packed. Values are sorted by shape: the literal with a NUL for
    every letter and digit, or, when `wide`, for every character of `_WORD`. Each
    frequent shape gets a node; the other values are tried with the wide shapes (which
    is what tokens with `-` and `_` in them need) and else stay text. None when no
    shape qualifies."""
    if len(lines) < _FIXED_ROWS:
        return None
    shapes = [line.translate(_WORD_TO_NUL if wide else _ALNUM_TO_NUL) for line in lines]
    number: Dict[str, int] = {}
    packs: List[Tuple[int, _Pack]] = []
    for shape, rows in Counter(shapes).most_common(_FIXED_SHAPES):
        if rows < _FIXED_ROWS:
            break
        if len(shape) < 4 or shape[0] != '"' or shape.count('"') != 2 or "\\" in shape \
                or not shape.isascii():
            continue
        pack = _pack_shape(shape, [line for line, own in zip(lines, shapes) if own == shape])
        if pack is not None:
            number[shape] = len(packs)
            packs.append((rows, pack))
    if not packs:
        return None if wide else _pack_fixed(lines, True)
    others = len(packs)
    if len(lines) == packs[0][0]:
        return packs[0][1]
    rest = [line for line, own in zip(lines, shapes) if own not in number]
    if rest:
        packs.append((len(rest), (None if wide else _pack_fixed(rest, True))
                      or _pack_text("\n".join(rest))))
    entry, selector = _ints_pack([number.get(shape, others) for shape in shapes])
    pack = _Pack(["p", entry, [[rows, part.entry] for rows, part in packs]], aux=selector)
    for _, part in packs:
        pack.then(part)
    return pack


def _pack_plain(lines: List[str], text: str) -> _Pack:
    """Values one by one: as numbers or with random characters packed where that is
    lighter, as text otherwise."""
    best = _pack_fixed(lines) or _pack_text(text)
    numbers = _read_numbers(lines)
    if numbers is not None:
        other = _pack_seq(*numbers)
        if other.weight() < best.weight() and _reads_back(other, len(lines), text):
            best = other
    return best


def _pack_dict(lines: List[str], distinct: List[str], try_steps: bool,
               plain: bool = False) -> _Pack:
    """A dictionary node; of the two ways to write the codes, the lighter one. With
    `plain` the distinct values are kept as text without looking for a lighter form."""
    number = dict((line, at) for at, line in enumerate(distinct))
    codes = list(map(number.__getitem__, lines))
    mode = 0
    entry, aux = _ints_pack(codes)
    if try_steps:
        last: Dict[int, int] = {}
        steps = []
        for at, code in enumerate(codes):
            steps.append(at - last[code] if code in last else 0)
            last[code] = at
        other_entry, other = _ints_pack(steps)
        if len(zlib.compress(other, 6)) < len(zlib.compress(aux, 6)):
            mode, entry, aux = 1, other_entry, other
    text = "\n".join(distinct)
    inner = _pack_text(text) if plain else _pack_plain(distinct, text)
    pack = _Pack(["d", len(distinct), mode, entry, inner.entry], aux=aux)
    pack.then(inner)
    return pack


def _read_numbers(lines: List[str]) -> Optional[Tuple[List[Any], List[int]]]:
    """(form, integers) when every literal is a whole number, a short decimal or a
    timestamp of one spelling; see `_spell`. What is read here is only a guess: the
    caller checks that the integers spell the same literals."""
    first = lines[0]
    try:
        if first[0] == '"':
            match = _STAMP.fullmatch(first)
            if match is None or set(map(len, lines)) != {len(first)}:
                return None
            digits = len(match.group(2) or "")
            seconds = {}
            heads = [line[1:20] for line in lines]
            for head in set(heads):
                seconds[head] = _days_of(int(head[:4]), int(head[5:7]), int(head[8:10])) * 86400 \
                    + int(head[11:13]) * 3600 + int(head[14:16]) * 60 + int(head[17:19])
            numbers = list(map(seconds.__getitem__, heads))
            if digits:
                scale = 10 ** digits
                numbers = [second * scale + int(line[21:21 + digits])
                           for second, line in zip(numbers, lines)]
            form: List[Any] = ["t", digits, match.group(1), match.group(3) or ""]
        elif "." in first:
            parts = [line.partition(".") for line in lines]
            digits = max(len(part[2]) for part in parts)
            if digits > 9:
                return None
            numbers = [int(whole + cut.ljust(digits, "0")) for whole, _, cut in parts]
            form = ["f", digits]
        else:
            numbers = list(map(int, lines))
            form = ["i"]
    except ValueError:
        return None
    limit = 1 << 53 if form[0] == "f" else 1 << 62
    if not -limit < min(numbers) <= max(numbers) < limit:
        return None
    return form, numbers


def _pack_seq(form: List[Any], numbers: List[int]) -> _Pack:
    """A number node: the integers as they are or as differences, whichever is lighter."""
    plain = _Pack(["n", form, 0], aux=b"")
    steps = _Pack(["n", form, 1], aux=b"")
    differences = map(int.__sub__, numbers, chain((0,), numbers))
    for pack, values in ((plain, numbers), (steps, differences)):
        entry, aux = _ints_pack(_zigzag(values))
        pack.entry.append(entry)
        pack.aux.append(aux)
    return steps if steps.weight() < plain.weight() else plain


def _reads_back(pack: _Pack, count: int, text: str) -> bool:
    """Does the reader give the literals `text` back from what was packed?"""
    try:
        source = _Source(b"".join(pack.text), b"".join(pack.aux), b"".join(pack.side))
        cursor = _Cursor(source)
        node = _node(json.loads(json.dumps(pack.entry, ensure_ascii=False)), count, cursor)
        cursor.finish()
        return _dumps_lines(node.values()) == text
    except (ValueError,) + _DAMAGE:
        return False


def _pack_group(text: str, count: int) -> Tuple[_Pack, Optional[Tuple[List[Any], List[int]]]]:
    """A group of `count` literals in the lightest form that reads back exactly, and
    its integers (see `_read_numbers`) when it has a number form that reads back."""
    if not count:
        return _pack_text(""), None
    lines = text.split("\n")
    distinct = list(dict.fromkeys(lines))
    if len(distinct) == 1:
        return _pack_const(distinct[0]), None
    numbers = _read_numbers(lines)
    if numbers is not None:
        pack = _pack_seq(*numbers)
        if not _reads_back(pack, count, text):
            numbers = None
        elif numbers[0][0] == "t":
            return pack, numbers                 # timestamps: other groups may lean on them
    if len(distinct) < _SMALL_DICT and len(distinct) * 4 <= count:
        pack = _pack_dict(lines, distinct, False)
    else:
        pack = _pack_plain(lines, text)
        if len(distinct) < count:
            other = _pack_dict(lines, distinct, True)
            if other.weight() < pack.weight():
                pack = other
    if pack.entry[0] != "t" and not _reads_back(pack, count, text):
        pack = _pack_text(text)
    return pack, numbers


def _pack_quick(text: str, count: int) -> _Pack:
    """A group of `count` literals in a form that costs next to nothing to find: one
    value, a small dictionary, or text. These hold the literals themselves."""
    if not count:
        return _pack_text(text)
    lines = text.split("\n")
    distinct = list(dict.fromkeys(lines))
    if len(distinct) == 1:
        return _pack_const(distinct[0])
    if len(distinct) < _SMALL_DICT and len(distinct) * 4 <= count:
        return _pack_dict(lines, distinct, False, plain=True)
    return _pack_text(text)


def _lean(numbers: List[int], there: List[int]) -> Optional[Tuple[int, List[int]]]:
    """(divisor, differences) to write `numbers` as `there` divided by a power of ten
    plus a small difference, or None when `there` is the coarser of the two."""
    digits = len(str(abs(there[0]))) - len(str(abs(numbers[0])))
    if digits < 0:
        return None
    divisor = 10 ** digits
    steps = [own - other // divisor for own, other in zip(numbers, there)]
    if not -(1 << 62) < min(steps) <= max(steps) < 1 << 62:
        return None
    return divisor, steps


def _lean_on(packs: List[Optional[_Pack]], numbers: List[Optional[Tuple[List[Any], List[int]]]],
             cells: List[_Cells]) -> None:
    """Rewrite number groups as differences to another number group where that is
    lighter: a timestamp that is given twice, in two spellings, is then stored once.
    A group leans only on a finer one, or on an earlier one of the same scale, so that
    no two lean on each other."""
    for number, own in enumerate(numbers):
        pack = packs[number]
        if own is None or pack is None:
            continue
        form, values = own
        best = None
        for other, theirs in enumerate(numbers):
            there = packs[other]
            if theirs is None or there is None or other == number or there.entry[0] != "n" \
                    or cells[other].starts != cells[number].starts \
                    or cells[other].tables != cells[number].tables \
                    or cells[other].count != cells[number].count:
                continue
            found = _lean(values, theirs[1])
            if found is None or found[0] == 1 and other > number:
                continue
            entry, aux = _ints_pack(_zigzag(found[1]))
            leaning = _Pack(["n", form, 2, entry, other, found[0]], aux=aux)
            if best is None or leaning.weight() < best.weight():
                best = leaning
        if best is not None and best.weight() < pack.weight():
            packs[number] = best


def _follows(codes: List[int], size: int, lines: List[str]) -> Optional[List[str]]:
    """The line that goes with each of the `size` codes when equal codes always have
    equal lines, else None."""
    if len(set(zip(codes[:_PROBE], lines[:_PROBE]))) != len(set(codes[:_PROBE])):
        return None
    line_of = dict(zip(codes, lines))
    found = [line_of[code] for code in range(size)]
    return found if list(map(found.__getitem__, codes)) == lines else None


def _map_on(packs: List[Optional[_Pack]], cells: List[_Cells], texts: List[List[str]]) -> None:
    """Rewrite groups as maps of a dictionary group (see `_Map`) where that is lighter:
    a field that is derived from another one, or that repeats whenever a request id
    does, is then stored once per distinct value of that one. A group is tried on the
    dictionary groups from the one with the fewest distinct values up and takes the
    first it follows from. Maps are not chained, and groups that lean stay as they are."""
    lines_of: Dict[int, List[str]] = {}

    def lines(number: int) -> List[str]:
        if number not in lines_of:
            lines_of[number] = "\n".join(texts[number]).split("\n")
        return lines_of[number]

    fixed: Set[int] = set()                  # groups that others need as they are
    for pack in packs:
        if pack is not None and pack.entry[0] == "n" and pack.entry[2] == 2:
            fixed.add(pack.entry[4])
    bases = sorted((number for number, pack in enumerate(packs)
                    if pack is not None and pack.entry[0] == "d"),
                   key=lambda number: packs[number].entry[1])  # type: ignore[union-attr]
    coded: Dict[Tuple[int, Tuple[Tuple[int, int], ...]], Tuple[List[int], int]] = {}
    mapped: Set[int] = set()
    for number, pack in enumerate(packs):
        if pack is None or number in fixed or not cells[number].count \
                or pack.entry[0] == "c" or pack.entry[0] == "n" and pack.entry[2] == 2:
            continue
        own = lines(number)
        distinct = pack.entry[1] if pack.entry[0] == "d" else len(set(own))
        if distinct == len(own):
            continue
        for base in bases:
            if base == number or base in mapped \
                    or packs[base].entry[1] < distinct:  # type: ignore[union-attr]
                continue
            spans = _spans(cells[base], cells[number])
            if spans is None:
                continue
            key = (base, tuple(spans))
            if key not in coded:
                coded[key] = _first_codes(lines(base), spans)
            codes, size = coded[key]
            found = _follows(codes, size, own) if distinct <= size < len(own) else None
            if found is None:
                continue
            inner = _pack_group("\n".join(found), size)[0]
            other = _Pack(["m", base, size, inner.entry])
            other.then(inner)
            if other.weight() < pack.weight():
                packs[number] = other
                mapped.add(number)
                fixed.add(base)
            break


def _check_leaves(values: Iterable[Any]) -> None:
    kinds = set(map(type, values))
    if not kinds <= _SCALARS:
        bad = sorted(kind.__name__ for kind in kinds - _SCALARS)
        raise TypeError("an event holds a value of type %s; the leaves of an event are "
                        "str, int, float, bool and None" % ", ".join(bad))


def _same_as(cell_texts: List[Dict[int, Tuple[str, ...]]], hidden: List[bool]
             ) -> List[Optional[int]]:
    """For every group: the group it repeats, or None. A group repeats another when the
    other has the same literals in every table of this one. The answer is never a group
    that itself repeats one."""
    seen: Dict[Tuple[int, Tuple[str, ...]], List[int]] = {}
    for number, held in enumerate(cell_texts):
        for cell in held.items():
            seen.setdefault(cell, []).append(number)
    base: List[Optional[int]] = [None] * len(cell_texts)
    for number, held in enumerate(cell_texts):
        if not held:
            continue
        for other in seen[next(iter(held.items()))]:
            there = cell_texts[other]
            if other != number and hidden[other] == hidden[number] and (
                    len(there) > len(held) or len(there) == len(held) and other < number) \
                    and all(there.get(table) == texts for table, texts in held.items()):
                base[number] = other
                break
    for number in range(len(base)):
        other = base[number]
        while other is not None and base[other] is not None:
            other = base[other]
        base[number] = other
    return base


def _lzma_stream(data: bytes) -> Tuple[int, bytes]:
    """(log2 of the dictionary size, the bytes) of `data` as one raw LZMA2 stream."""
    # One dictionary over the whole stream; no position bits (the data has no fixed
    # alignment) and the longest matches, which is what repeated columns give.
    exponent = max(12, min(30, (len(data) - 1).bit_length()))
    filters = [{"id": lzma.FILTER_LZMA2, "preset": 6, "dict_size": 1 << exponent,
                "pb": 0, "nice_len": 273}]
    return exponent, lzma.compress(data, format=lzma.FORMAT_RAW, filters=filters)


def _pack_stream(data: bytes, effort: str) -> Tuple[int, int, bytes]:
    """(method, parameter, stored bytes) for the one main stream of a version 1 chunk."""
    if not data:
        return _STORED, 0, data
    if effort == "fast":
        packed = zlib.compress(data, 1)
        return (_DEFLATE, 0, packed) if len(packed) < len(data) else (_STORED, 0, data)
    exponent, packed = _lzma_stream(data)
    return (_LZMA, exponent, packed) if len(packed) < len(data) else (_STORED, 0, data)


def _deflate(data: bytes, level: int) -> bytes:
    """`data` as a raw deflate stream: no header and no checksum of its own."""
    engine = zlib.compressobj(level, zlib.DEFLATED, -15, 9)
    return engine.compress(data) + engine.flush()


def _squeeze(data: bytes, effort: str, quick: bool = False,
             within: Optional[float] = None) -> Tuple[int, int, bytes]:
    """(method, parameter, stored bytes) for one stream of a version 2 chunk. "fast"
    deflates lightly. "dense" takes the smaller of deflate and LZMA2, and deflate also
    when it is larger by no more than the share `within` (`_DEFLATE_WITHIN` when it
    is not given): it is read several times faster. `quick` is for a stream that
    every reader needs: deflate, whatever LZMA2 would give."""
    if not data:
        return _STORED, 0, data
    packed = _deflate(data, 1 if effort == "fast" else _DEFLATE_LEVEL)
    method, parameter = _RAW_DEFLATE, 0
    if effort != "fast" and not quick:
        exponent, other = _lzma_stream(data)
        if len(packed) > len(other) * (1.0 + (_DEFLATE_WITHIN if within is None else within)):
            method, parameter, packed = _LZMA, exponent, other
    return (method, parameter, packed) if len(packed) < len(data) else (_STORED, 0, data)


class _Plan(object):
    """A chunk before it is written: the tables, the groups and the bytes of every
    group in the form chosen for it. Both format versions are written from this."""

    __slots__ = ("count", "tables", "skeletons", "cells", "packs", "repeats", "rowmap",
                 "rowmap_aux", "loose_count", "loose_text")

    def __init__(self, count: int, tables: List[_Table], skeletons: List[List[Any]],
                 cells: List[_Cells], packs: List[Optional[_Pack]],
                 repeats: List[Optional[int]], rowmap: Optional[List[int]], rowmap_aux: bytes,
                 loose_count: int, loose_text: bytes) -> None:
        self.count = count
        self.tables = tables
        self.skeletons = skeletons      # per table: its skeleton tokens as they are stored
        self.cells = cells
        self.packs = packs              # per group; None for one that repeats another
        self.repeats = repeats          # per group: the group it repeats, or None
        self.rowmap = rowmap            # the ints entry of the table of every row, or None
        self.rowmap_aux = rowmap_aux
        self.loose_count = loose_count
        self.loose_text = loose_text


def encode_chunk(events: Sequence[Dict[str, Any]], effort: str = "dense", *,
                 deflate_only: bool = False, deflate_within: Optional[float] = None) -> bytes:
    """Encode events (dicts as `json.loads` gives them) into the bytes of one chunk.

    `effort` "dense" gives the smallest bytes; "fast" takes for every column the first
    form that is cheap to find and compresses lightly. Both are read by `decode_chunk`.
    With `deflate_only`, keep the column plan but skip LZMA2 on every stream. With
    `deflate_within`, a stream is deflated when that is at most this share larger than
    LZMA2 (0.3 is 30%), in place of the share this module has (`_DEFLATE_WITHIN`).
    The same settings and events always give the same bytes. Raises TypeError for a value that JSON
    does not have (a tuple, bytes, a key that is not a str, a subclass of a JSON type):
    it could not be given back as it is.
    """
    return _write_two(_plan(events, effort), effort, deflate_only=deflate_only,
                      deflate_within=deflate_within)


def _encode_one(events: Sequence[Dict[str, Any]], effort: str = "dense") -> bytes:
    """The same events as a version 1 chunk, which this code wrote before and still
    reads. Kept for the tests that hold `decode_chunk` to that."""
    return _write_one(_plan(events, effort), effort)


def _plan(events: Sequence[Dict[str, Any]], effort: str) -> _Plan:
    """Split the events into tables and groups and choose the form of every group."""
    if effort not in _EFFORTS:
        raise ValueError("effort is one of %s, got %r" % (", ".join(_EFFORTS), effort))
    dense = effort == "dense"
    if not isinstance(events, (list, tuple)):
        events = list(events)
    # 1. Skeleton and leaves of every event; rows with one skeleton are filed together.
    numbers: Dict[Tuple[Any, ...], int] = {}
    filed: List[List[List[Any]]] = []
    owners: List[int] = []
    for event in events:
        if type(event) is not dict:
            raise TypeError("an event must be a dict, got %s" % type(event).__name__)
        tokens: List[Any] = []
        leaves: List[Any] = []
        _split(event, tokens, leaves)
        skeleton = tuple(tokens)
        number = numbers.get(skeleton)
        if number is None:
            number = numbers[skeleton] = len(filed)
            filed.append([])
        filed[number].append(leaves)
        owners.append(number)
    # 2. Skeletons with enough rows become tables; the other rows are kept whole.
    tables: List[_Table] = []
    skeletons: List[List[Any]] = []
    renumber: List[int] = []
    kept: List[List[List[Any]]] = []
    for skeleton, number in numbers.items():
        tokens = _stored_tokens(skeleton)
        rows = filed[number]
        if len(rows) < _TABLE_ROWS and _depth(skeleton) <= _LOOSE_DEPTH:
            for leaves in rows:
                _check_leaves(chain.from_iterable(
                    leaf if type(leaf) is list else (leaf,) for leaf in leaves))
            renumber.append(-1)
            continue
        shape = _Shape(tokens)
        totals = [sum(map(len, column)) for column, listed
                  in zip(zip(*rows), shape.lists) if listed] if rows else []
        renumber.append(len(tables))
        tables.append(_Table(shape, len(rows), totals))
        skeletons.append(tokens)
        kept.append(rows)
    loose_at = len(tables)
    owners = [renumber[owner] if renumber[owner] >= 0 else loose_at for owner in owners]
    loose_lines = [json.dumps(event, ensure_ascii=False, separators=(",", ":"))
                   for event, owner in zip(events, owners) if owner == loose_at]
    # 3. The text of every cell, filed under its group.
    cells = _layout(tables)
    texts: List[List[str]] = [[] for _ in cells]
    cell_texts: List[Dict[int, Tuple[str, ...]]] = [{} for _ in cells]
    for at, table in enumerate(tables):
        lists = table.shape.lists
        for slot, column in enumerate(zip(*kept[at])):
            group = table.values[slot][0]
            if lists[slot]:
                lengths = _dumps_lines(list(map(len, column)))
                where = table.lengths[slot][0]  # type: ignore[index]
                texts[where].append(lengths)
                cell_texts[where][at] = cell_texts[where].get(at, ()) + (lengths,)
                column = tuple(chain.from_iterable(column))
            _check_leaves(column)
            text = _dumps_lines(column)
            if column:
                texts[group].append(text)
            cell_texts[group][at] = cell_texts[group].get(at, ()) + (text,)
    # 4. Every group in its form: the lightest one, or for "fast" the first cheap one.
    repeats = _same_as(cell_texts, [group.hidden for group in cells])
    rowmap, rowmap_aux = None, b""
    if owners and (len(tables) > 1 or loose_lines and tables):
        rowmap, rowmap_aux = _ints_pack(owners)
    packs: List[Optional[_Pack]] = []
    sequences: List[Optional[Tuple[List[Any], List[int]]]] = []
    for number, group in enumerate(cells):
        text = "\n".join(texts[number])
        pack, found = None, None
        if repeats[number] is not None:
            pass                                 # stored as ["e", that group]
        elif dense:
            pack, found = _pack_group(text, group.count)
        else:
            pack = _pack_quick(text, group.count)
        packs.append(pack)
        sequences.append(found)
    if dense:
        _lean_on(packs, sequences, cells)
        _map_on(packs, cells, texts)
    return _Plan(len(owners), tables, skeletons, cells, packs, repeats, rowmap, rowmap_aux,
                 len(loose_lines), _to_bytes("\n".join(loose_lines)))


def _write_one(plan: _Plan, effort: str) -> bytes:
    """The bytes of a version 1 chunk: one main stream and the side stream."""
    main_text: List[bytes] = []
    main_aux: List[bytes] = [plan.rowmap_aux] if plan.rowmap is not None else []
    side: List[bytes] = []
    entries: List[Any] = []
    for number, pack in enumerate(plan.packs):
        if pack is None:
            entries.append(["e", plan.repeats[number]])
            continue
        entries.append(pack.entry)
        main_text.extend(pack.text)
        main_aux.extend(pack.aux)
        side.extend(pack.side)
    main_text.append(plan.loose_text)
    aux = b"".join(main_aux)
    directory = _to_bytes(json.dumps(
        [plan.count, [[table.rows, tokens, table.totals]
                      for table, tokens in zip(plan.tables, plan.skeletons)],
         plan.loose_count, plan.rowmap, entries, len(plan.loose_text), len(aux)],
        ensure_ascii=False, separators=(",", ":")))
    main = b"".join([_LENGTH.pack(len(directory)), directory, aux] + main_text)
    method, parameter, stored = _pack_stream(main, effort)
    side_bytes = b"".join(side)
    body = b"".join([
        _STREAM.pack(method, parameter, len(main), len(stored)),
        _STREAM.pack(_STORED, 0, len(side_bytes), len(side_bytes)),
        stored, side_bytes])
    return _HEAD.pack(_MAGIC, 1, zlib.crc32(body)) + body


def _kin(lines: List[bytes], homes: Dict[bytes, int]) -> int:
    """The stream that holds most of these lines of text already, when it holds enough
    of them (`_KIN`, by their bytes, on a sample of the lines); else 0."""
    votes: Dict[int, int] = {}
    total = 0
    for line in lines[::max(1, len(lines) // _KIN_LINES)]:
        total += len(line)
        home = homes.get(line)
        if home is not None:
            votes[home] = votes.get(home, 0) + len(line)
    if not votes:
        return 0
    best = max(votes, key=votes.__getitem__)
    return best if votes[best] >= _KIN * total else 0


def _write_two(plan: _Plan, effort: str,
               squeeze: Callable[..., Tuple[int, int, bytes]] = _squeeze, *,
               deflate_only: bool = False, deflate_within: Optional[float] = None) -> bytes:
    """The bytes of a version 2 chunk: the head, the streams and the side area.
    `squeeze` compresses one stream (the tests store them as they are); it is given
    `deflate_within` only when there is one."""
    share = () if deflate_within is None else (deflate_within,)
    cells, tables = plan.cells, plan.tables
    # Stream 0 is the head, stream 1 the skeletons. Per stream: its aux and text parts.
    parts: List[Tuple[List[bytes], List[bytes]]] = [
        ([plan.rowmap_aux] if plan.rowmap is not None else [], []),
        ([], [_to_bytes(json.dumps(plan.skeletons, ensure_ascii=False, separators=(",", ":")))])]
    sizes = [[len(plan.rowmap_aux) if plan.rowmap is not None else 0, 0],
             [0, len(parts[1][1][0])]]
    side: List[bytes] = []
    side_size = 0
    shared = 0                           # the stream that small groups are added to
    homes: Dict[bytes, int] = {}         # a line of text -> the first stream that has it
    records: List[List[Any]] = []
    for number, (group, pack) in enumerate(zip(cells, plan.packs)):
        record: List[Any] = [list(group.path), int(group.hidden), group.count]
        if pack is None:
            record.extend([["e", plan.repeats[number]], 0, 0, 0, 0])
        else:
            text, aux = b"".join(pack.text), b"".join(pack.aux)
            weight = len(text) + len(aux)
            lines = text.split(b"\n") if len(text) >= _KIN_BYTES and _KIN <= 1.0 else []
            stream = _kin(lines, homes) if lines else 0
            if stream:
                pass
            elif weight <= _INLINE:
                stream = 0
            elif weight >= _BUNDLE:
                stream = len(parts)
                parts.append(([], []))
                sizes.append([0, 0])
            else:
                if not shared or sum(sizes[shared]) + weight > _BUNDLE:
                    shared = len(parts)
                    parts.append(([], []))
                    sizes.append([0, 0])
                stream = shared
            for line in lines:
                homes.setdefault(line, stream)
            record.extend([pack.entry, stream, sizes[stream][1], sizes[stream][0], side_size])
            parts[stream][0].append(aux)
            parts[stream][1].append(text)
            sizes[stream][0] += len(aux)
            sizes[stream][1] += len(text)
            side.extend(pack.side)
            side_size += sum(map(len, pack.side))
        if group.hidden:
            # The item total of each of its list columns, which the table kept before.
            record.append([tables[at].sizes[slot]
                           for at, slot in zip(group.tables, group.slots)])
        records.append(record)
    loose = [plan.loose_count, 0, 0]
    if plan.loose_count:
        loose = [plan.loose_count, len(parts), len(plan.loose_text)]
        parts.append(([], [plan.loose_text]))
        sizes.append([0, len(plan.loose_text)])
    # Every leaf position, table by table, names its group: the hidden one for a
    # position that holds lists of scalars, whose values are in the group before it.
    width = 1 if len(cells) <= 1 << 8 else 2 if len(cells) <= 1 << 16 else 4
    entries = array(_TYPECODE[width])
    for table in tables:
        entries.extend([beside[0] if beside is not None else values[0]
                        for values, beside in zip(table.values, table.lengths)])
    if _BIG_ENDIAN:
        entries.byteswap()
    packed = []
    listed = []
    for number in range(1, len(parts)):
        # The loose rows are read by every `leaves`, like the head: deflate for both.
        method, parameter, stored = squeeze(b"".join(parts[number][0] + parts[number][1]),
                                            effort, deflate_only or number == loose[1], *share)
        packed.append(stored)
        listed.append([method, parameter, len(stored), sizes[number][0], sizes[number][1]])
    directory = _to_bytes(json.dumps(
        [plan.count, [table.rows for table in tables],
         [len(table.shape.paths) for table in tables], plan.rowmap, listed, records, loose,
         width, sizes[0][0], side_size],
        ensure_ascii=False, separators=(",", ":")))
    main = b"".join([_LENGTH.pack(len(directory)), directory, entries.tobytes()]
                    + parts[0][0] + parts[0][1])
    method, parameter, stored = squeeze(main, effort, True)
    body = b"".join([_STREAM.pack(method, parameter, len(main), len(stored)), stored]
                    + packed + side)
    return _HEAD.pack(_MAGIC, _VERSION, zlib.crc32(body)) + body
