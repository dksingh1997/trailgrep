"""The chunk reader and the chunk writer in native code.

    available() -> bool
    decode_chunk(data) -> NativeChunk    # .count .row(i) .rows(ordinals) .find(needle) ...
    writes() -> bool
    encode_chunk(rows, effort) -> bytes or None

`decode_chunk` here reads the bytes `codec.encode_chunk` wrote, in either format
version, and gives the answers `codec.decode_chunk` gives: the same values of the same
types in the same order, the same rows for a search, the same streams decompressed in
the same order. The reading is done by a library written in Rust
(`native/trailgrep-core`), loaded with `ctypes`; there is no compiled extension module.
The Python reader stays the reference, and this module falls back on it (below).

Which reader is used
--------------------
`TRAILGREP_CHUNK_NATIVE` says it: `auto` (the default) uses the library when it can be
loaded, `off` never does, `require` raises `NativeError` when it cannot be loaded.
`available()` answers for the caller that picks a reader; `decode_chunk` of this module
always needs the library.

The library is looked for in this order, under the names `libtrailgrep_core.dylib` and
`libtrailgrep_core.so`:

  1. the file `TRAILGREP_NATIVE_LIB` names; when it is set, nowhere else;
  2. the folder `_native` in the `trailgrep` package;
  3. `native/target/release` of a source checkout, where `native/build.sh` puts it.

A library whose `tg_abi_version()` is not the number this module expects is taken for
absent. A library that was built before `keys` and `times` were added is used without
them: both then answer None, as they do for a chunk the Python reader has. One that
was built before the writer was added writes nothing: `writes()` is False.

The writer
----------
`encode_chunk` here gives the bytes of a chunk for rows that hold nothing but what
JSON has (dicts with `str` keys, lists, `str`, `int`, `float`, `bool` and None, each
of exactly that type). It makes what `codec.encode_chunk` makes: the same tables, the
same groups, the same form for every group and the same streams, so either reader
reads it. The rows cross as one JSON text (`json.dumps`), the constants of `codec`
with them, and the library does the rest without holding the interpreter lock. A
large chunk is written on several threads (choosing the form of every group, and
compressing the streams); the bytes are the same on any number of them.

`TRAILGREP_CHUNK_NATIVE_WRITE` says whether it is used: `auto` (the default) writes
with the library when `TRAILGREP_CHUNK_NATIVE` lets it be loaded, `off` writes with
`codec.encode_chunk`. `encode_chunk` answers None for rows it leaves to the Python
writer: rows that `json.dumps` does not take, an event nested deeper than the
interpreter's stack, a row with a key twice, timestamps followed by more than
letters outside ASCII, a chunk of more than `MAX_OUTPUT` bytes, a library that is
gone or fails. The caller then encodes them with `codec`; nothing is lost and
nothing is written twice. Rows with values that JSON does not have must not be given
to it: `json.dumps` would write a tuple as a list and a key that is a number as
text, where `codec.encode_chunk` raises `TypeError`.

Rows that are not the caller's alone are given as `texts`: the JSON text of each
row, taken when the row was found to hold nothing but what JSON has
(`rows.prepare(..., snapshot=True)`). Ingest does that. The lists and dicts inside an
event still belong to whoever handed it over, and one that is changed between then
and the writing of the chunk would be written as it is by then, by `json.dumps` that
asks no questions: a key `1` added next to a key `"1"` would become one key, and one
of the two values would be gone. With `texts` the chunk holds every event as it was
when the engine took it.

Which bytes: the writer chooses between the forms of a group by what zlib makes of
them, as the Python writer does. With the same zlib the two give the same form for
every group and the same streams (`zlib_version()` names the library's); with another
one, a group may get another form of the same values. Deflate and LZMA2 are those of
the libraries each side is built with, so the compressed bytes of a stream can
differ between the two while what they decompress to does not.

How answers cross
-----------------
One call into the library per method, one buffer back. Row ordinals are packed 32-bit
numbers. Values of events are the text of their JSON literals, as the chunk holds them
or as its packed forms spell them, and are read here with `json.loads` (so an int stays
an int, `-0.0`, `NaN` and big integers stay what they were, and a lone surrogate comes
back through `surrogatepass`). Lists of leaves name each distinct literal once. Rows
that are asked for by ordinal come as the text of the rows; all rows come by column
and are put together here as `codec` does it, so that a value a column repeats is one
object in every row that has it.

Where the Python reader takes over
----------------------------------
The library declines what it was not built for, and the chunk is then read by
`codec.decode_chunk` from the same bytes, for good:

  * a chunk with a shape nested deeper than about 200 containers, when its rows are
    asked for (`row`, `rows`): rows asked for by ordinal are handed over as JSON text,
    and `json` reads nested text recursively;
  * a chunk of more than 2**24 rows, or an answer of 2 GiB or more;
  * a chunk that would have the library keep more decoded than its size allows (64
    values and 1 KiB of written-out text for every byte of the chunk; never less than
    2**22 values and 64 MiB, never more than 2**28 values and 2 GiB): a damaged
    directory can claim any number of values, so the claim is held against the size;
  * a row that is kept whole and has one key twice in one object (no writer makes one);
  * a path or a name that is no `str`.

`opened()` then lists what the library decompressed, followed by what the Python
reader decompressed after it.

Damaged chunks
--------------
What is wrong with a chunk is reported as `ValueError`, as `codec` does, and never
crashes the process. `decode_chunk` refuses everything `codec.decode_chunk` refuses.
For bytes that are damaged and still pass the checksum, the library is the stricter of
the two in some places (see `native/README.md`): it can raise where the Python reader
gives an answer from the damage.

A `NativeChunk` may be used from several threads: calls on one chunk wait for each
other, calls on different chunks run side by side.
"""

from __future__ import annotations

import ctypes
import functools
import json
import os
import re
import struct
import sys
import threading
from array import array
from itertools import islice, repeat
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from . import codec

__all__ = ["NativeChunk", "NativeError", "available", "can_write", "decode_chunk",
           "encode_chunk", "library_path", "mode", "write_mode", "writes", "written",
           "zlib_version",
           "MODE_VARIABLE", "LIBRARY_VARIABLE", "WRITE_VARIABLE"]

MODE_VARIABLE = "TRAILGREP_CHUNK_NATIVE"
LIBRARY_VARIABLE = "TRAILGREP_NATIVE_LIB"
WRITE_VARIABLE = "TRAILGREP_CHUNK_NATIVE_WRITE"
_MODES = ("auto", "off", "require")
_WRITE_MODES = ("auto", "off")
#: What `tg_abi_version()` of a library this module can use returns.
_ABI = 1
#: The most bytes one answer of the library has (`MAX_OUTPUT` in its `error.rs`), and
#: the most that are copied out of one: `ctypes.string_at` takes a C `int`.
MAX_OUTPUT = (1 << 31) - 1
#: The most threads the writer takes when the number is left to it, and the bytes of
#: text in the groups of a chunk from which it is written on more than one: what
#: `encode_chunk` passes when its caller names none (`store.Formats` passes those of
#: `TRAILGREP_CHUNK_WRITE_THREADS_AUTO` and `TRAILGREP_CHUNK_WRITE_THREAD_BYTES`).
AUTO_THREADS = 4
THREAD_BYTES = 1 << 18
_NAMES = ("libtrailgrep_core.dylib", "libtrailgrep_core.so")
#: What a call into the library returns: an answer, a message about a damaged chunk,
#: a chunk it leaves to the Python reader, a failure of the library itself.
_OK, _CORRUPT, _DECLINED, _FAILED = 0, 1, 2, 3
_NEEDLE = re.compile(rb"[a-z0-9]+")
_BIG_ENDIAN = sys.byteorder == "big"
_U32 = [code for code in "IL" if array(code).itemsize == 4][0]
_I64 = [code for code in "lq" if array(code).itemsize == 8][0]
_LISTS = struct.Struct("<5I")
_THREE = struct.Struct("<3I")
_TWO = struct.Struct("<2I")
_STAMPS = struct.Struct("<Iqq")


class NativeError(RuntimeError):
    """The native library is asked for and cannot be used."""


class _Buffer(ctypes.Structure):
    """Bytes the library hands back; `tg_buf_free` takes them again."""

    _fields_ = [("ptr", ctypes.c_void_p), ("len", ctypes.c_size_t), ("cap", ctypes.c_size_t)]


class _Library(object):
    """The functions of one loaded library, with their signatures."""

    def __init__(self, path: str) -> None:
        self.path = path
        library = ctypes.CDLL(path)
        version = library.tg_abi_version
        version.restype = ctypes.c_uint32
        version.argtypes = []
        if version() != _ABI:
            raise NativeError("%s has ABI version %d, this code needs %d"
                              % (path, version(), _ABI))
        handle, data, size = ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t
        out = ctypes.POINTER(_Buffer)

        def function(name: str, *arguments: Any) -> Any:
            found = getattr(library, name)
            found.restype = ctypes.c_int32
            found.argtypes = list(arguments)
            return found

        def later(name: str, *arguments: Any) -> Any:
            """A function that an older build of the library does not have."""
            try:
                return function(name, *arguments)
            except AttributeError:
                return None

        self.open = function("tg_open", data, size, ctypes.POINTER(ctypes.c_void_p),
                             ctypes.POINTER(ctypes.c_uint64), ctypes.POINTER(ctypes.c_uint32), out)
        self.opened = function("tg_opened", handle, out)
        self.rows = function("tg_rows", handle, data, size, out)
        self.all_rows = function("tg_all_rows", handle, out)
        self.find = function("tg_find", handle, data, size, out)
        self.group_hits = function("tg_group_hits", handle, data, size, out)
        self.holders = function("tg_holders", handle, data, size, out)
        self.leaves = function("tg_leaves", handle, data, size, out)
        self.stamps = function("tg_stamps", handle, data, size, out)
        self.ascii_hashes = later("tg_ascii_hashes", data, size, out)
        self.keys = later("tg_keys", handle, data, size, out)
        self.times = later("tg_times", handle, data, size, out)
        self.top_values = function("tg_top_values", handle, data, size, ctypes.c_int32, out)
        self.top_keys = function("tg_top_keys", handle, out)
        self.fields = function("tg_fields", handle, out)
        self.loose_rows = function("tg_loose_rows", handle, out)
        self.spell = function("tg_spell", data, size, data, size, out)
        self.unpack = function("tg_unpack", ctypes.c_uint32, ctypes.c_uint32, data, size,
                               ctypes.c_uint64, out)
        self.encode = later("tg_encode", data, size, ctypes.POINTER(ctypes.c_double), size, out)
        self.zlib_version = later("tg_zlib_version", out)
        self.close = library.tg_close
        self.close.restype = None
        self.close.argtypes = [handle]
        self.free = library.tg_buf_free
        self.free.restype = None
        self.free.argtypes = [out]
        self.panics = library.tg_panic_count
        self.panics.restype = ctypes.c_uint64
        self.panics.argtypes = []

    def call(self, function: Any, *arguments: Any) -> Tuple[int, bytes]:
        """Call a function that fills a buffer: its status and the bytes it gave."""
        buffer = _Buffer()
        status = function(*(arguments + (ctypes.byref(buffer),)))
        try:
            size = buffer.len
            if size > MAX_OUTPUT:
                raise NativeError("the library handed back %d bytes; %d is the most that "
                                  "are taken from it" % (size, MAX_OUTPUT))
            data = ctypes.string_at(buffer.ptr, size) if buffer.ptr and size else b""
        finally:
            self.free(ctypes.byref(buffer))
        return status, data


_LOCK = threading.Lock()
#: What was last loaded: the value of `TRAILGREP_NATIVE_LIB` it was looked up for, and
#: the library or why there is none.
_LOADED: Dict[str, Any] = {}


def _places() -> List[str]:
    """The files that may be the library, in the order in which they are tried."""
    named = os.environ.get(LIBRARY_VARIABLE, "")
    if named:
        return [named]
    package = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    checkout = os.path.dirname(os.path.dirname(package))
    names = _NAMES if sys.platform == "darwin" else _NAMES[::-1]
    return [os.path.join(folder, name)
            for folder in (os.path.join(package, "_native"),
                           os.path.join(checkout, "native", "target", "release"))
            for name in names]


def _library() -> _Library:
    """The loaded library; `NativeError` says where it was looked for when there is none."""
    key = os.environ.get(LIBRARY_VARIABLE, "")
    with _LOCK:
        if _LOADED.get("key") != key:
            found: Optional[_Library] = None
            tried = []
            for path in _places():
                if not os.path.isfile(path):
                    tried.append("%s: no such file" % path)
                    continue
                try:
                    found = _Library(path)
                    break
                except (OSError, AttributeError, NativeError) as error:
                    tried.append("%s: %s" % (path, error))
            _LOADED.clear()
            _LOADED.update(key=key, library=found, why="; ".join(tried))
        if _LOADED["library"] is None:
            raise NativeError("the native chunk reader cannot be loaded (%s). Build it with "
                              "native/build.sh, or name the library with %s"
                              % (_LOADED["why"], LIBRARY_VARIABLE))
        return _LOADED["library"]


def mode() -> str:
    """What `TRAILGREP_CHUNK_NATIVE` asks for: "auto" (use the library when it can be
    loaded; the default), "off" or "require"."""
    value = os.environ.get(MODE_VARIABLE, "").strip().lower() or "auto"
    if value not in _MODES:
        raise ValueError("%s must be one of %s, got %r" % (MODE_VARIABLE, ", ".join(_MODES), value))
    return value


def available() -> bool:
    """Should chunks be read with the library? False when it is turned off or cannot be
    loaded; with "require", a library that cannot be loaded is a `NativeError`."""
    asked = mode()
    if asked == "off":
        return False
    try:
        _library()
    except NativeError:
        if asked == "require":
            raise
        return False
    return True


def library_path() -> str:
    """The file the library was loaded from; `NativeError` when it cannot be loaded."""
    return _library().path


# --------------------------------------------------------------------------- writing


def write_mode() -> str:
    """What `TRAILGREP_CHUNK_NATIVE_WRITE` asks for: "auto" (write chunks with the
    library when it is used at all; the default) or "off"."""
    value = os.environ.get(WRITE_VARIABLE, "").strip().lower() or "auto"
    if value not in _WRITE_MODES:
        raise ValueError("%s must be one of %s, got %r"
                         % (WRITE_VARIABLE, ", ".join(_WRITE_MODES), value))
    return value


def can_write() -> bool:
    """Does the library have a writer? `NativeError` when it cannot be loaded."""
    return _library().encode is not None


def writes() -> bool:
    """Should chunks be written with the library? False when it is turned off
    (`TRAILGREP_CHUNK_NATIVE_WRITE`, or `TRAILGREP_CHUNK_NATIVE` for all of it), cannot
    be loaded, or was built before it had a writer."""
    if write_mode() == "off" or not available():
        return False
    return can_write()


def zlib_version() -> Optional[str]:
    """The version of the zlib the library's writer compresses with, or None for a
    library without a writer."""
    library = _library()
    if library.zlib_version is None:
        return None
    status, data = library.call(library.zlib_version)
    return str(data, "ascii", "replace") if status == _OK else None


#: How many chunks the library wrote, and how many it left to the Python writer.
_WRITTEN = [0, 0]


def written() -> Tuple[int, int]:
    """(chunks the library wrote, chunks `encode_chunk` left to the Python writer)
    since this module was loaded."""
    return _WRITTEN[0], _WRITTEN[1]


def _left() -> None:
    with _LOCK:
        _WRITTEN[1] += 1


def encode_chunk(rows: Sequence[Dict[str, Any]], effort: str = "dense", *,
                 deflate_only: bool = False, deflate_within: Optional[float] = None,
                 threads: int = 0, texts: Optional[Sequence[bytes]] = None,
                 auto_threads: Optional[int] = None,
                 thread_bytes: Optional[int] = None) -> Optional[bytes]:
    """The bytes `codec.encode_chunk` gives for these rows and arguments, written by
    the library; None when the rows are left to the Python writer (see the module's
    text). The rows must hold nothing but what JSON has, and must be the caller's
    alone; of rows that are not, `texts` is the JSON text of each as it was when it
    was found to be so, and the chunk is written from that text.

    `threads` is on how many threads a large chunk is written (0: as many as the
    process may use, `auto_threads` at most), and `thread_bytes` how much text its
    groups have before it is written on more than one. The bytes do not depend on
    any of the three."""
    try:
        library = _library()
    except NativeError:
        # The library was there when the caller chose this writer and is gone now.
        return _left()
    if library.encode is None or effort not in codec._EFFORTS:
        return None
    given = (effort == "dense", bool(deflate_only),
             codec._DEFLATE_WITHIN if deflate_within is None else deflate_within,
             codec._DEFLATE_LEVEL, codec._INLINE, codec._BUNDLE, codec._KIN, codec._KIN_BYTES,
             codec._KIN_LINES, codec._TABLE_ROWS, codec._LOOSE_DEPTH, codec._FIXED_ROWS,
             codec._FIXED_BITS, codec._FIXED_SHAPES, codec._RANDOM_SHARE, codec._SMALL_DICT,
             codec._PROBE, threads,
             AUTO_THREADS if auto_threads is None else auto_threads,
             THREAD_BYTES if thread_bytes is None else thread_bytes)
    # Numbers only: `float` would also take the text of one, which the Python writer
    # does not.
    if not all(isinstance(value, (int, float)) for value in given):
        return _left()
    try:
        values = [float(value) for value in given]
        if texts is None:
            text = json.dumps(rows, ensure_ascii=False,
                              separators=(",", ":")).encode("utf-8", "surrogatepass")
        elif len(texts) != len(rows):
            return _left()
        else:
            text = b"[" + b",".join(texts) + b"]"
    except (TypeError, ValueError, OverflowError, RecursionError):
        return _left()
    options = (ctypes.c_double * len(values))(*values)
    try:
        status, data = library.call(library.encode, text, len(text), options, len(values))
    except NativeError:
        return _left()
    if status != _OK:
        return _left()
    with _LOCK:
        _WRITTEN[0] += 1
    return data


def _damaged(error: BaseException) -> ValueError:
    """What `codec` says for something a damaged chunk raised."""
    return ValueError("corrupt chunk: %s: %s" % (type(error).__name__, error))


def _reading(function: Callable[..., Any]) -> Callable[..., Any]:
    """Report what an answer that cannot be read raises as a plain ValueError: the text
    of a damaged chunk can be text that is no JSON, or no UTF-8."""
    @functools.wraps(function)
    def call(*args: Any) -> Any:
        try:
            return function(*args)
        except (ValueError, IndexError, KeyError, TypeError, OverflowError,
                struct.error) as error:
            if type(error) is ValueError:
                raise
            raise _damaged(error)
    return call


def _numbers(data: Any, code: str = _U32) -> List[int]:
    """Packed little-endian numbers as a list."""
    numbers = array(code)
    numbers.frombytes(data)
    if _BIG_ENDIAN:
        numbers.byteswap()
    return numbers.tolist()


def can_hash_ascii() -> bool:
    """Older reader libraries have no writer entry point."""
    return _library().ascii_hashes is not None


def ascii_hashes(leaves: List[str]) -> List[int]:
    """One call per chunk. Embedded NULs and Unicode stay on the Python path."""
    library = _library()
    packed = "\x00".join(leaves).encode("ascii")
    status, data = library.call(library.ascii_hashes, packed, len(packed))
    if status != _OK or len(data) % 4:
        raise NativeError("native token hashing failed")
    return _numbers(data)


def _loads(data: Any) -> Any:
    """JSON text from the library as objects."""
    return json.loads(str(data, "utf-8", "surrogatepass"))


_rows = _reading(_loads)


def _block(data: memoryview, at: int) -> Tuple[Optional[List[int]], Any, int]:
    """A block of lists of leaves in its packed form (see `leaves.rs`): the length of
    each list (None: each is one leaf), the leaves one after the other (a list, or
    something to iterate once), and where the block ends."""
    count, leaves, _, flags, size = _LISTS.unpack_from(data, at)
    at += _LISTS.size
    lengths = None
    if not flags & 1:
        lengths = _numbers(data[at:at + 4 * count])
        at += 4 * count
    codes: Any = None
    if not flags & 2:
        codes = _numbers(data[at:at + 4 * leaves])
        at += 4 * leaves
    distinct = _loads(data[at:at + size])
    at += size
    return lengths, distinct if codes is None else map(distinct.__getitem__, codes), at


def _lists(data: memoryview, at: int) -> Tuple[List[List[Any]], int]:
    """Lists of leaves from their packed form, and where it ends."""
    lengths, values, at = _block(data, at)
    if lengths is None:
        return [[value] for value in values], at
    feed = iter(values)
    # Sparse fields often have no value at almost every position. Avoid a
    # temporary iterator per empty cell, but keep returning independent lists.
    return [list(islice(feed, length)) if length else [] for length in lengths], at


def _assemble(steps: List[Any], columns: List[List[Any]], count: int) -> List[Any]:
    """`count` rows from one list of values per leaf position, put together as
    `codec` does it: column-wise, from the innermost containers outwards, every
    container a new object. A step is (0, leaf position), (1, the keys of an object)
    or (2, the width of a list)."""
    stack: List[List[Any]] = []
    for kind, what in steps:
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


@_reading
def _all_rows(found: bytes, count: int) -> List[Any]:
    """The answer of `tg_all_rows` (see `rows.rs`): the rows of every table from their
    columns, and the rows that are kept whole, each at its ordinal."""
    data = memoryview(found)
    tables, placed, loose = _THREE.unpack_from(data, 0)
    at = _THREE.size
    out: List[Any] = [None] * count if placed else []
    for _ in range(tables):
        rows, positions, size = _THREE.unpack_from(data, at)
        at += _THREE.size
        steps = _loads(data[at:at + size])
        at += size
        ordinals = None
        if placed:
            ordinals = _numbers(data[at:at + 4 * rows])
            at += 4 * rows
        columns: List[List[Any]] = []
        for _ in range(positions):
            listed = struct.unpack_from("<I", data, at)[0]
            lengths, values, at = _block(data, at + 4)
            if not listed:
                columns.append(values if type(values) is list else list(values))
            elif lengths is None:
                columns.append([[value] for value in values])
            else:
                feed = iter(values)
                columns.append([list(islice(feed, length)) for length in lengths])
        built = _assemble(steps, columns, rows)
        if ordinals is None:
            out = built
        else:
            for ordinal, row in zip(ordinals, built):
                out[ordinal] = row
    if loose:
        ordinals = _numbers(data[at:at + 4 * loose])
        for ordinal, row in zip(ordinals, _loads(data[at + 4 * loose:])):
            out[ordinal] = row
    return out


@_reading
def _top_values(found: bytes) -> Tuple[Dict[int, List[Any]], List[int], List[int]]:
    """The answer of `tg_top_values`: the rows of each kind, then the lists."""
    data = memoryview(found)
    nested_size, other_size, lists_size = _THREE.unpack_from(data, 0)
    at = _THREE.size
    nested = _numbers(data[at:at + 4 * nested_size])
    at += 4 * nested_size
    other = _numbers(data[at:at + 4 * other_size])
    at += 4 * other_size
    rows = _numbers(data[at:at + 4 * lists_size])
    lists, _ = _lists(data, at + 4 * lists_size)
    return dict(zip(rows, lists)), nested, other


@_reading
def _holders(found: bytes) -> List[Tuple[Tuple[str, ...], List[Any], List[int]]]:
    """The answer of `tg_holders`: per group its keys and leaves, then every row."""
    data = memoryview(found)
    _, size = _TWO.unpack_from(data, 0)
    at = _TWO.size + size
    entries = _loads(data[_TWO.size:at])
    rows = _numbers(data[at:])
    out = []
    at = 0
    for keys, leaves in entries:
        out.append((tuple(keys), leaves, rows[at:at + len(leaves)]))
        at += len(leaves)
    return out


@_reading
def _leaves(found: bytes) -> List[List[Any]]:
    """The answer of `tg_leaves`."""
    return _lists(memoryview(found), 0)[0]


@_reading
def _stamps(found: bytes) -> Optional[Tuple[List[int], Tuple[int, str], Tuple[int, str]]]:
    """The answer of `tg_stamps`: nothing, or the two ends and the numbers."""
    data = memoryview(found)
    if not struct.unpack_from("<I", data, 0)[0]:
        return None
    size, low, high = _STAMPS.unpack_from(data, 4)
    at = 4 + _STAMPS.size
    texts = _loads(data[at:at + size])
    return _numbers(data[at + size:], _I64), (low, texts[0]), (high, texts[1])


@_reading
def _grouped(found: bytes, count: int) -> Tuple[List[Any], List[int]]:
    """The answer of `tg_keys`: the keys, and for every row the number of its key."""
    data = memoryview(found)
    rows, keys, size = _THREE.unpack_from(data, 0)
    at = _THREE.size + 4 * rows
    numbers = _numbers(data[_THREE.size:at])
    listed = _loads(data[at:at + size])
    if rows != count or len(numbers) != count or len(listed) != keys \
            or (numbers and max(numbers) >= keys):
        raise ValueError("corrupt chunk: %d keys for %d rows of %d" % (keys, rows, count))
    return listed, numbers


@_reading
def _times(found: bytes, count: int) -> Optional[List[int]]:
    """The answer of `tg_times`: nothing, or the nanoseconds of every row."""
    data = memoryview(found)
    if not struct.unpack_from("<I", data, 0)[0]:
        return None
    numbers = _numbers(data[4:], _I64)
    if len(numbers) != count:
        raise ValueError("corrupt chunk: %d times for %d rows" % (len(numbers), count))
    return numbers


_keys = _reading(lambda found: set(_loads(found)))
_names = _reading(_loads)


class NativeChunk(object):
    """A decoded chunk, read by the native library. It has the interface of
    `codec.Chunk` and gives the same answers; see the module for where the Python
    reader takes over (among them: `row` and `rows` of a chunk with a shape nested
    deeper than about 200 containers).

    `count` is the number of rows. Unlike `codec.Chunk`, one chunk may be used from
    several threads. `close()` frees what the library holds for the chunk before the
    object goes away.
    """

    def __init__(self, library: _Library, data: bytes, handle: Optional[int], count: int,
                 streams: int, twin: Optional[codec.Chunk] = None) -> None:
        self.count = count
        self._streams = streams
        self._library = library
        # The library reads from these bytes for as long as its handle lives.
        self._data = data
        self._handle = handle
        self._lock = threading.Lock()
        # The Python reader of the same bytes, once the library left the chunk to it,
        # and the streams the library had decompressed by then.
        self._twin = twin
        self._before: List[int] = [0]
        #: Why the library left the chunk to the Python reader, in its words.
        self.declined: Optional[str] = None
        self._closed = False

    # ------------------------------------------------------------------ the library

    def _ask(self, function: Any, *arguments: Any) -> Optional[bytes]:
        """The answer of one call into the library; None when the chunk is read by the
        Python reader (`self._twin`), before the call or because of it. The lock is
        held by the caller."""
        if self._closed:
            raise ValueError("this chunk is closed")
        if self._twin is not None:
            return None
        status, data = self._library.call(function, self._handle, *arguments)
        if status == _OK:
            return data
        if status == _CORRUPT:
            raise ValueError(data.decode("utf-8", "replace"))
        self._hand_over(data.decode("utf-8", "replace"))
        return None

    def _hand_over(self, why: str) -> codec.Chunk:
        """Leave the chunk to the Python reader, for good."""
        if self._closed:
            raise ValueError("this chunk is closed")
        if self._twin is None:
            twin = codec.decode_chunk(self._data)
            status, data = self._library.call(self._library.opened, self._handle)
            if status == _OK:
                self._before = _numbers(data)
            self._twin = twin
            self.declined = why
            self._release()
        return self._twin

    def _release(self) -> None:
        handle, self._handle = self._handle, None
        if handle is not None:
            self._library.close(handle)

    def close(self) -> None:
        """Free what the library holds for this chunk. A closed chunk cannot be read."""
        with self._lock:
            self._closed = True
            self._release()

    def __del__(self) -> None:
        try:
            if getattr(self, "_handle", None) is not None:
                self._release()
        except Exception:  # pragma: no cover - the interpreter is going away
            pass

    # ------------------------------------------------------------------ streams

    @property
    def streams(self) -> int:
        """How many separately compressed streams the chunk has (1 in version 1)."""
        return self._streams

    def opened(self) -> List[int]:
        """The streams that were decompressed so far, in that order. Stream 0 is the
        head, which `decode_chunk` reads; a version 1 chunk is one stream."""
        with self._lock:
            found = self._ask(self._library.opened)
            if found is not None:
                return _numbers(found)
            seen = list(self._before)
            for number in self._twin.opened():  # type: ignore[union-attr]
                if number not in seen:
                    seen.append(number)
            return seen

    # ------------------------------------------------------------------ rows

    def row(self, ordinal: int) -> Dict[str, Any]:
        """The row with this ordinal (0-based), as a new object."""
        return self.rows((ordinal,))[0]

    def rows(self, ordinals: Optional[Iterable[int]] = None) -> List[Dict[str, Any]]:
        """All rows in order, or the rows with the given ordinals in the given order.
        Every row is a new object that the caller may change. A chunk with a shape
        nested deeper than about 200 containers is handed to the Python reader for
        this."""
        wanted: Optional[List[int]] = None
        packed = b""
        if ordinals is not None:
            wanted = list(ordinals)
            for ordinal in wanted:
                if type(ordinal) is not int or not 0 <= ordinal < self.count:
                    raise IndexError("no row %r in a chunk of %d rows" % (ordinal, self.count))
            numbers = array(_U32, wanted)
            if _BIG_ENDIAN:
                numbers.byteswap()
            packed = numbers.tobytes()
        with self._lock:
            if wanted is None:
                found = self._ask(self._library.all_rows)
            else:
                found = self._ask(self._library.rows, packed, len(wanted))
            if found is not None:
                try:
                    return _rows(found) if wanted is not None else _all_rows(found, self.count)
                except RecursionError:
                    # Rows that `json` cannot read back: the Python reader builds them.
                    self._hand_over("rows nested deeper than json reads")
            twin = self._twin
            return twin.rows() if wanted is None else twin.rows(wanted)  # type: ignore[union-attr]

    # ------------------------------------------------------------------ search

    def find(self, needle: bytes) -> List[int]:
        """The ordinals (ascending, each once) of the rows that hold `needle` in a leaf.

        `needle` is lowercase ASCII letters and digits. A string leaf holds it when it is
        in the string with A-Z lowercased; a number or a boolean when it is in its JSON
        text (`12`, `0.5`, `true`). See `codec.Chunk.find`.
        """
        if not isinstance(needle, bytes) or _NEEDLE.fullmatch(needle) is None:
            raise ValueError("a needle is lowercase ASCII letters and digits, got %r" % (needle,))
        with self._lock:
            found = self._ask(self._library.find, needle, len(needle))
            if found is None:
                return self._twin.find(needle)  # type: ignore[union-attr]
            return _numbers(found)

    def top_keys(self) -> Set[str]:
        """The top-level keys of the rows that are kept by column (not of loose rows)."""
        with self._lock:
            found = self._ask(self._library.top_keys)
            if found is None:
                return self._twin.top_keys()  # type: ignore[union-attr]
            return _keys(found)

    def loose_rows(self) -> List[int]:
        """The rows that are not kept by column: `holders` gives no leaf of theirs."""
        with self._lock:
            found = self._ask(self._library.loose_rows)
            if found is None:
                return self._twin.loose_rows()  # type: ignore[union-attr]
            return _numbers(found)

    def fields(self) -> List[str]:
        """The dotted paths of the fields that the rows kept by column have leaves
        under: every path `leaves` finds something for in those rows. The fields of
        loose rows are not among them."""
        with self._lock:
            found = self._ask(self._library.fields)
            if found is None:
                return self._twin.fields()  # type: ignore[union-attr]
            return _names(found)

    def top_values(self, name: str) -> Tuple[Dict[int, List[Any]], List[int], List[int]]:
        """What the rows kept by column have under the top-level key `name`, without
        building the rows: for each row where it is a list of scalars, that list as it
        is stored (a new one; it can be empty); the rows where it is a list with
        objects or lists inside; and the rows where it is anything else (a scalar,
        nothing, an object). A row without the key is in none of the three, and
        neither is a loose row."""
        with self._lock:
            if not isinstance(name, str):
                return self._hand_over("a name that is no string").top_values(name)
            key = name.encode("utf-8", "surrogatepass")
            found = self._ask(self._library.top_values, key, len(key), 1)
            if found is None:
                return self._twin.top_values(name)  # type: ignore[union-attr]
            return _top_values(found)

    def holders(self, needles: Sequence[bytes]
                ) -> List[Tuple[Tuple[str, ...], List[Any], List[int]]]:
        """The leaves that hold every one of the needles, as `find` reads "hold": for
        each group of values that has such leaves, the keys the leaves are under (from
        the top of the event down), the leaves, and for each of them the row it is in.
        The leaves of loose rows are not given. See `codec.Chunk.holders`.
        """
        if not needles:
            raise ValueError("no needle")
        try:
            ordered = sorted(dict.fromkeys(needles), key=len, reverse=True)
            ordered[0]
        except (TypeError, IndexError) as error:
            raise _damaged(error)
        wrong = [needle for needle in ordered
                 if not isinstance(needle, bytes) or _NEEDLE.fullmatch(needle) is None]
        if wrong and wrong[0] is ordered[0]:
            raise ValueError("a needle is lowercase ASCII letters and digits, got %r"
                             % (ordered[0],))
        with self._lock:
            if wrong:
                # The columns are asked for the longest needle before the others are
                # looked at, and what they say is kept.
                found = self._ask(self._library.group_hits, ordered[0], len(ordered[0]))
                if found is None:
                    return self._twin.holders(ordered)  # type: ignore[union-attr]
                raise ValueError("a needle is lowercase ASCII letters and digits, got %r"
                                 % (wrong[0],))
            packed = struct.pack("<%dI" % (len(ordered) + 1), len(ordered),
                                 *map(len, ordered)) + b"".join(ordered)
            found = self._ask(self._library.holders, packed, len(packed))
            if found is None:
                return self._twin.holders(ordered)  # type: ignore[union-attr]
            return _holders(found)

    # ------------------------------------------------------------------ leaves of a field

    def leaves(self, path: str) -> Optional[List[List[Any]]]:
        """For every row, in order, the leaves of the field `path`, exactly as
        `trailgrep.core.flatten.flatten(row).get(path, [])` gives them, without building
        the rows. Every inner list is a new one. Only the groups of this path are
        decoded, and in a version 2 chunk only their streams read."""
        with self._lock:
            if not isinstance(path, str):
                return self._hand_over("a path that is no string").leaves(path)
            key = path.encode("utf-8", "surrogatepass")
            found = self._ask(self._library.leaves, key, len(key))
            if found is None:
                return self._twin.leaves(path)  # type: ignore[union-attr]
            return _leaves(found)

    def keys(self, paths: Sequence[str]) -> Optional[Tuple[List[Any], List[int]]]:
        """The rows by what they have in some fields: the distinct combinations of
        leaves (a key is a list with, for each path, the leaves `leaves` gives for a
        row), in the order in which the rows first have them, and for every row the
        number of its key. Two rows with one number have the same leaves in these
        fields; two keys can still be equal (`1.0` and `1.00` are one value), and the
        caller that tells keys apart by their values finds that out.

        None when this cannot say: a library without the call, a chunk the Python
        reader has, a path that is no string. The caller then reads `leaves`, which
        say the same row by row. `codec.Chunk` has no such method."""
        function = self._library.keys
        if function is None:
            return None
        try:
            names = [path.encode("utf-8", "surrogatepass") for path in paths]
        except (AttributeError, TypeError, UnicodeError):
            return None
        packed = struct.pack("<%dI" % (len(names) + 1), len(names),
                             *map(len, names)) + b"".join(names)
        with self._lock:
            found = self._ask(function, packed, len(packed))
            if found is None:
                return None
            return _grouped(found, self.count)

    def times(self, path: str) -> Optional[List[int]]:
        """For a field that every row has as one timestamp written like
        `2026-12-20T10:00:00Z` or `2026-12-20T10:00:00.123Z` (see `strict_nanos` in
        `native/trailgrep-core/src/leaves.rs`): the nanoseconds of each since 1970, in
        the order of the rows, as `trailgrep.engine.fake._nanos` reads them. None for
        every other field, for a library without the call and for a chunk the Python
        reader has: `stamps` and `leaves` have the values. `codec.Chunk` has no such
        method."""
        function = self._library.times
        if function is None or not isinstance(path, str):
            return None
        try:
            key = path.encode("utf-8", "surrogatepass")
        except UnicodeError:
            return None
        with self._lock:
            found = self._ask(function, key, len(key))
            if found is None:
                return None
            return _times(found, self.count)

    def stamps(self, path: str) -> Optional[Tuple[List[int], Tuple[int, str], Tuple[int, str]]]:
        """For a field that every row has as one timestamp, all in one spelling: the
        whole number each is stored as, in the order of the rows, and the smallest and
        the largest of those numbers, each with the timestamp it stands for. None for
        every other field; `leaves` has its values. See `codec.Chunk.stamps`."""
        with self._lock:
            if not isinstance(path, str):
                return self._hand_over("a path that is no string").stamps(path)
            key = path.encode("utf-8", "surrogatepass")
            found = self._ask(self._library.stamps, key, len(key))
            if found is None:
                return self._twin.stamps(path)  # type: ignore[union-attr]
            return _stamps(found)


def decode_chunk(data: bytes) -> NativeChunk:
    """Read the bytes `codec.encode_chunk` wrote, in either format version, with the
    native library. `data` is bytes or anything that gives its bytes (a bytearray, a
    memoryview, a mapped file); what is not `bytes` is copied. The checksum of the
    whole chunk is checked here. Of a version 2 chunk only the head is decompressed
    here. Raises ValueError for bytes that are not a chunk, are cut short or are
    damaged, wherever `codec.decode_chunk` does, and `NativeError` when the library
    cannot be loaded."""
    library = _library()
    if type(data) is not bytes:
        # A copy that cannot change or go away while the library reads from it.
        try:
            data = bytes(memoryview(data))
        except (TypeError, ValueError, BufferError) as error:
            raise _damaged(error)
    handle = ctypes.c_void_p()
    count = ctypes.c_uint64()
    streams = ctypes.c_uint32()
    status, message = library.call(library.open, data, len(data), ctypes.byref(handle),
                                   ctypes.byref(count), ctypes.byref(streams))
    if status == _OK:
        return NativeChunk(library, data, handle.value, count.value, streams.value)
    if status == _CORRUPT:
        raise ValueError(message.decode("utf-8", "replace"))
    # A chunk the library does not take on: the Python reader has it from the start.
    twin = codec.decode_chunk(data)
    chunk = NativeChunk(library, data, None, twin.count, twin.streams, twin)
    chunk.declined = message.decode("utf-8", "replace")
    return chunk
