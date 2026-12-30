"""Turn the bytes of one object into records: streaming decompression and parsers.

Every parser is a generator that reads the object in chunks and yields one dict per
record, so memory stays flat however large the object is. A record that cannot be parsed
is counted in `ParseStats.bad_records` and skipped; it never stops the object. A caller
that wants to see such records sets `ParseStats.on_reject`; where a refused record sits
is worked out only then, so a record that parses costs nothing more.
"""

from __future__ import annotations

import codecs
import csv
import importlib
import io
import json
import re
import shutil
import tempfile
import zlib
from datetime import date, datetime, time, timedelta
from decimal import Decimal
from operator import length_hint
from typing import Any, BinaryIO, Callable, Dict, Iterable, Iterator, List, Optional, Tuple

from trailgrep.core import jsondepth, jsonnumber

# Turns one line of text into a record, or into None to skip the line.
LineParser = Callable[[str], Optional[Dict[str, Any]]]
# Told about a record the reader refused: `(code, text, line, offset, cut)`. See
# `ParseStats.on_reject`.
OnReject = Callable[[str, Optional[str], Optional[int], Optional[int], bool], Any]

COMPRESSIONS = ("none", "gzip", "zstd", "auto")
FORMATS = ("jsonl", "json_array", "json_concat", "cloudtrail", "csv", "text", "parquet", "auto")

CHUNK_BYTES = 1 << 20
# How much compressed input is read at a time.
COMPRESSED_CHUNK_BYTES = 1 << 17
# zlib's window setting for "gzip header and trailer".
_GZIP_WBITS = 16 + zlib.MAX_WBITS
# How much of an object `auto` looks at to pick a format.
SNIFF_BYTES = 1 << 16
# A single JSON record larger than this is treated as damaged rather than read into memory.
MAX_RECORD_CHARS = 64 * 1024 * 1024
LOOKAHEAD_CHARS = 1 << 16
# The largest window of JSON text that is copied to count its brackets in one pass; in
# a larger one, which a single huge record makes, they are counted in two.
_MARKED_CHARS = 4 << 20
# Enough text to recognise how a JSON document opens (`[`, `{"Records": [`).
_OPENING_CHARS = 256

GZIP_MAGIC = b"\x1f\x8b"
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
PARQUET_MAGIC = b"PAR1"

_WHITESPACE = re.compile(r"[ \t\n\r]*")
_CLOUDTRAIL_OPEN = re.compile(r'[ \t\n\r]*\{[ \t\n\r]*"Records"[ \t\n\r]*:[ \t\n\r]*\[')
# What follows the array of a wrapper object: its closing brace, or more members.
_WRAPPER_NEXT = re.compile(r"[ \t\n\r]*([},])")
_WRAPPER_OPENINGS: Dict[Tuple[str, ...], Any] = {}
_COMPRESSED_SUFFIX = re.compile(r"\.(gz|gzip|zst|zstd)$")
_ARRAY_OPEN = re.compile(r"\[[ \t\n\r]*[{\]]")
_INFINITY = float("inf")


def _finite(text: str, _float: Any = float, _most: float = _INFINITY) -> Optional[float]:
    """The value of a JSON number that has a fraction or an exponent. One too large for
    a float (`1e999`) reads as infinity, which is no more JSON than `Infinity` written
    out: a search answer that holds it cannot be read by a browser, and one such value
    turns every sum and average over its field into NaN. It becomes null as well."""
    value = _float(text)
    return None if value == _most or value == -_most else value


# NaN and Infinity are not JSON; the engine would reject them, so they become null.
# A whole number beyond the largest float becomes null as well (`jsonnumber.whole`): it
# is `1e999` in another spelling, and one such value fails every sum over its field.
# `strict=False` accepts raw control characters inside strings, which real logs contain.
_DECODER = json.JSONDecoder(strict=False, parse_constant=lambda name: None,
                            parse_float=_finite, parse_int=jsonnumber.whole)
#: `json.loads` for JSON that a record holds as text in one of its fields: the values
#: that are not JSON become null there as they do in the record itself.
decode_field_json = json.JSONDecoder(parse_constant=lambda name: None,
                                     parse_float=_finite,
                                     parse_int=jsonnumber.whole).decode
_SCAN = _DECODER.scan_once
_DECODE = _DECODER.decode
_ENCODER = json.JSONEncoder(ensure_ascii=False, separators=(",", ":"), default=str)

# Why a record was refused: the `code` given to `ParseStats.on_reject`.
INVALID_JSON = "invalid_json"            # text that is not JSON where a record should be
NOT_AN_OBJECT = "not_an_object"          # JSON, but a number, a text or a list: no fields
CSV_EXTRA_CELLS = "csv_extra_cells"      # a row with more cells than the header
CSV_ERROR = "csv_error"                  # a row the CSV reader could not read
LINE_NOT_PARSED = "line_not_parsed"      # the source's line parser refused the line
# The most text of one refused record handed to `on_reject` by the readers that cut the
# record out of a window. A line is handed over as it is, whatever its length.
REJECT_TEXT_CHARS = 1 << 16


class FormatError(Exception):
    """A format or compression that cannot be handled: a bad name or a missing package."""


class ParseStats(object):
    """Counters filled in while one object is read.

    on_reject: None, or a callable that is told about every bad record as it is
        counted: `on_reject(code, text, line, offset, cut)`. `code` is one of the
        constants above. `text` is the refused record as text, or None when the reader
        has none. `line` is its line in the decompressed object, from 1, for the
        formats read line by line (`jsonl`, `csv`, `text`); `offset` is where it starts,
        in characters of the decompressed text, for damaged JSON in the formats read
        value by value. Both are None when the reader does not know. `cut` is True when
        `text` is only the start of the record.
    format: the format the object is read as, once `parse_records` has chosen it.
    """

    def __init__(self) -> None:
        self.raw_bytes = 0     # bytes after decompression
        self.bad_records = 0   # lines or values that could not be parsed
        self.on_reject: Optional[OnReject] = None
        self.format: Optional[str] = None


def _value_text(value: Any) -> Tuple[Optional[str], bool]:
    """A decoded JSON value as text again, for `on_reject`: `(text, whether it was cut)`.
    Encoded piece by piece, so a huge value costs no more than the part that is kept."""
    parts: List[str] = []
    size = 0
    try:
        for part in _ENCODER.iterencode(value):
            parts.append(part)
            size += len(part)
            if size > REJECT_TEXT_CHARS:
                break
    except (TypeError, ValueError, RecursionError):
        return None, False
    return "".join(parts)[:REJECT_TEXT_CHARS], size > REJECT_TEXT_CHARS


# -- decompression -------------------------------------------------------------------


def _read_ahead(stream: BinaryIO, size: int) -> Tuple[bytes, Optional[Exception]]:
    """Read the first `size` bytes of a stream, or fewer if it ends or fails first.

    Returns the bytes and the exception that stopped the read, if there was one. Give
    both to `_Prefixed`, which raises the exception once the bytes have been used, so
    the readable start of a damaged object is still parsed.
    """
    parts: List[bytes] = []
    try:
        while size > 0:
            data = stream.read(size)
            if not data:
                break
            parts.append(data)
            size -= len(data)
    except Exception as err:
        return b"".join(parts), err
    return b"".join(parts), None


class _Prefixed(object):
    """A read-only stream that returns `head` first and then the rest of `stream`.

    failure: an exception met while reading the head; raised in place of the rest.
    """

    def __init__(self, head: bytes, stream: BinaryIO, failure: Optional[Exception] = None):
        self._head = head
        self._stream = stream
        self._failure = failure

    def read(self, size: int = -1) -> bytes:
        head = self._head
        if not head:
            if self._failure is not None:
                raise self._failure
            return self._stream.read(size)
        if size is None or size < 0:
            self._head = b""
            return head if self._failure is not None else head + self._stream.read()
        # Hand out the head on its own, even when more was asked for.
        self._head = head[size:]
        return head[:size]


class _Counted(object):
    """A read-only stream that adds every byte read to `stats.raw_bytes`."""

    def __init__(self, stream: BinaryIO, stats: ParseStats):
        self._stream = stream
        self._stats = stats

    def read(self, size: int = -1) -> bytes:
        data = self._stream.read(size)
        self._stats.raw_bytes += len(data)
        return data


class _Gunzip(object):
    """A read-only stream of the decompressed content of a gzip stream.

    Differs from `gzip.GzipFile` in one way that matters here: when the input is cut
    short or damaged, `read` first returns everything that could be decompressed and
    only the next call raises, so the readable start of the object is not lost.
    Files made of several gzip members, with or without zero padding, are read whole.
    """

    def __init__(self, stream: BinaryIO):
        self._stream = stream
        self._inflate = zlib.decompressobj(_GZIP_WBITS)
        self._input = b""       # compressed bytes not yet decompressed
        self._in_member = False  # the current gzip member has received input
        self._failure: Optional[Exception] = None
        self._finished = False

    def read(self, size: int = -1) -> bytes:
        wanted = size if size is not None and size >= 0 else 1 << 62
        parts: List[bytes] = []
        while wanted > 0 and not self._finished:
            if self._failure is not None:
                if parts:
                    break
                raise self._failure
            try:
                data = self._inflate_some(min(wanted, CHUNK_BYTES))
            except (zlib.error, EOFError) as err:
                self._failure = err
                continue
            if data:
                parts.append(data)
                wanted -= len(data)
        return b"".join(parts)

    def _inflate_some(self, wanted: int) -> bytes:
        """Decompress up to `wanted` bytes. May return nothing without being at the end."""
        if self._inflate.eof:
            # One member ended; whatever follows it starts the next one.
            self._input = self._inflate.unused_data
            self._inflate = zlib.decompressobj(_GZIP_WBITS)
            self._in_member = False
        at_end = False
        if not self._input:
            self._input = self._stream.read(COMPRESSED_CHUNK_BYTES)
            at_end = not self._input
        if not self._in_member:
            if at_end:
                self._finished = True
                return b""
            self._input = self._input.lstrip(b"\x00")  # padding between members
            if not self._input:
                return b""
            self._in_member = True
        # With no input left this still drains output the decompressor is holding.
        data = self._inflate.decompress(self._input, wanted)
        self._input = self._inflate.unconsumed_tail
        if at_end and not data and not self._inflate.eof:
            raise EOFError("compressed data ended before the end of the gzip stream")
        return data


def _optional(module: str, purpose: str, package: Optional[str] = None) -> Any:
    """Import an optional package, or explain what to install."""
    try:
        return importlib.import_module(module)
    except ImportError:
        name = package or module
        raise FormatError("%s need the %r package, which is not installed: pip install %s"
                          % (purpose, name, name))


def detect_compression(head: bytes) -> str:
    """Name the compression from an object's first bytes: `gzip`, `zstd` or `none`."""
    if head[:2] == GZIP_MAGIC:
        return "gzip"
    if head[:4] == ZSTD_MAGIC:
        return "zstd"
    return "none"


def open_decompressed(stream: BinaryIO, compression: str = "auto") -> BinaryIO:
    """Return a binary stream of the decompressed content of `stream`.

    compression: `none`, `gzip`, `zstd`, or `auto` to decide from the magic bytes.

    `gzip` and `zstd` say what the content is expected to be. The first bytes decide: a
    file that was stored unpacked, or packed the other way, under a source that normally
    writes gzip is read as what it is instead of failing.
    """
    if compression in ("auto", "gzip", "zstd"):
        head, failure = _read_ahead(stream, 4)
        compression = detect_compression(head)
        stream = _Prefixed(head, stream, failure)  # type: ignore
    if compression == "none":
        return stream
    if compression == "gzip":
        return _Gunzip(stream)  # type: ignore
    if compression == "zstd":
        zstandard = _optional("zstandard", "zstd-compressed objects")
        return zstandard.ZstdDecompressor().stream_reader(stream, read_across_frames=True)
    raise FormatError("unknown compression %r: use one of %s"
                      % (compression, ", ".join(COMPRESSIONS)))


# -- text helpers --------------------------------------------------------------------


def _line_blocks(stream: BinaryIO, chunk_bytes: int) -> Iterator[str]:
    """Yield the decoded text of `stream` in large blocks that end at a line break.

    Splitting a block on `\\n` gives whole lines. Decoding a block at a time is much
    cheaper than decoding line by line.
    """
    parts: List[bytes] = []
    first = True
    while True:
        chunk = stream.read(chunk_bytes)
        if not chunk:
            break
        cut = chunk.rfind(b"\n")
        if cut < 0:
            parts.append(chunk)
            continue
        parts.append(chunk[:cut])
        block = b"".join(parts).decode("utf-8", "replace")
        parts = [chunk[cut + 1:]]
        if first:
            block = block.lstrip("\ufeff")
            first = False
        yield block
    block = b"".join(parts).decode("utf-8", "replace")
    if first:
        block = block.lstrip("\ufeff")
    if block:
        yield block


class _JsonText(object):
    """The text of a stream, held as a sliding window for decoding JSON value by value.

    `text[pos:]` is what has not been consumed. `fill()` drops the consumed part and
    appends more input. `base` counts the characters dropped so far, so `base + pos` is
    a position in the whole text.
    """

    def __init__(self, stream: BinaryIO, chunk_bytes: int):
        self._stream = stream
        self._chunk = chunk_bytes
        self._decoder = codecs.getincrementaldecoder("utf-8-sig")("replace")
        self.text = ""
        self.pos = 0
        self.base = 0
        self.eof = False
        self.failure: Optional[Exception] = None
        # Refill while this much text is still ahead, so that a value is rarely cut off
        # by the end of the window. A cut-off value costs a failed decode and a retry.
        self.lookahead = min(LOOKAHEAD_CHARS, chunk_bytes // 16)

    def fill(self) -> bool:
        """Read more input. Returns False once the stream is exhausted."""
        if self.eof:
            return False
        pending = len(self.text) - self.pos
        try:
            # Reading as much as is already pending keeps one huge record linear to parse.
            data = self._stream.read(max(self._chunk, pending))
        except Exception as err:
            # The input is damaged from here on. Treat it as the end, so that what is
            # already in the window gets parsed; `check()` then reports the damage.
            self.failure = err
            data = b""
        if data:
            more = self._decoder.decode(data)
        else:
            more = self._decoder.decode(b"", True)
            self.eof = True
        self.text = self.text[self.pos:] + more
        self.base += self.pos
        self.pos = 0
        return bool(data)

    def need(self, count: int) -> None:
        """Read until `count` characters are ahead of `pos`, or the input ends."""
        while len(self.text) - self.pos < count and self.fill():
            pass

    def check(self) -> None:
        """Raise the read error that cut the input short, if there was one."""
        if self.failure is not None:
            raise self.failure


def _too_deep(buf: _JsonText, stats: ParseStats, text: str, pos: int, end: int) -> None:
    """Count the value in `text[pos:end]` as one bad record: it is nested deeper than
    `jsondepth.MAX_DEPTH`. Reading goes on right after it."""
    stats.bad_records += 1
    if stats.on_reject is not None:
        stop = min(end, pos + REJECT_TEXT_CHARS)
        stats.on_reject(INVALID_JSON, text[pos:stop], None, buf.base + pos, stop < end)
    buf.pos = end


def _damaged(buf: _JsonText, stats: ParseStats, text: str, pos: int, where: int) -> None:
    """Count the value that starts at `pos` as one bad record and leave the window at
    `where`, from where the caller looks for the next line."""
    size = len(text)
    stats.bad_records += 1
    buf.pos = min(max(where, pos), size)
    if stats.on_reject is not None:
        # What is skipped: from the start of the value to the end of the line the
        # error is on, as far as the window and the limit reach.
        stop = text.find("\n", buf.pos)
        whole = 0 <= stop <= pos + REJECT_TEXT_CHARS
        if not whole:
            stop = min(size, pos + REJECT_TEXT_CHARS)
        stats.on_reject(INVALID_JSON, text[pos:stop], None, buf.base + pos,
                        not whole and not (buf.eof and stop == size))


def _json_values(buf: _JsonText, stats: ParseStats, array: bool,
                 whole: bool = False) -> Iterator[Any]:
    """Yield JSON values from `buf`, one at a time.

    With `array` the values are the elements of an array whose `[` was already consumed,
    and the generator stops after the closing `]`. Otherwise they are values that follow
    one another with optional whitespace between, until the input ends.

    With `whole` as well, that array opened the input and the input is read to its end:
    the closing `]` ends the array and not the reading. What follows is read the same
    way, be it another array (pages saved one after another, a second file appended),
    objects on lines of their own, or text that is neither, which is counted as bad
    records. A `]` can also be met early, on the line the reader resumes at after a
    damaged record; the records after it are then still read. A byte order mark between
    two values (the start of an appended file) is skipped.

    A syntax error counts one bad record, and decoding resumes on the next line. A value
    nested deeper than `jsondepth.MAX_DEPTH` counts one bad record too, and decoding
    resumes right after it: its end is known, so what follows it on the line is read.

    That is so for a value that every decoder reads, which is one of up to
    `jsondepth.MOST_MAX_DEPTH` levels. Past that it depends on the interpreter whether
    the decoder reads the value or gives up on it (Python 3.9 does near 950 levels,
    newer ones far later), and one that gives up cannot say where the value ends. So
    such a value is answered the way that one answers it, whichever decoder this is:
    one bad record, and decoding resumes on the next line. Damage that lies deeper
    than that is the same case, as only a decoder that goes that deep ever meets it.
    """
    scan = _SCAN
    skip_space = _WHITESPACE.match
    lookahead = buf.lookahead
    count = str.count
    deep = jsondepth.is_deep
    limit = jsondepth.MAX_DEPTH
    # A value has a "[" or a "{" for every level it is deep, and a character more to
    # close each. So one that is short, or has few of them, is not looked at again.
    # They are counted in a copy of the window in which "{" is written as "[": making
    # the copy costs little, and one count over a value is half the work of two.
    gate = 2 * limit
    reach = max(limit, jsondepth.MOST_MAX_DEPTH)    # as deep as every decoder reads
    marked = None   # the window `marks` was made from
    marks = ""
    resync = False
    inside = True   # with `whole`: between the `[` and the `]` of an array
    while True:
        text = buf.text
        size = len(text)
        if resync:
            cut = text.find("\n", buf.pos)
            if cut < 0:
                buf.pos = size
                if not buf.fill():
                    return
                continue
            buf.pos = cut + 1
            resync = False
        pos = skip_space(text, buf.pos).end()
        if size - pos <= lookahead and not buf.eof:
            buf.pos = pos
            buf.fill()
            continue
        if pos == size:
            buf.pos = pos
            if not buf.fill():
                return
            continue
        if array:
            lead = text[pos]
            if lead == ",":
                buf.pos = pos + 1
                continue
            if lead == "]":
                buf.pos = pos + 1
                if not whole:
                    return
                inside = False
                continue
            if whole and (lead == "\ufeff" or (lead == "[" and not inside)):
                # Between two values of the input: the mark an appended file starts
                # with, or the next array. Inside an array a `[` opens an element
                # that is an array, which is one value that is not an object.
                inside = inside or lead == "["
                buf.pos = pos + 1
                continue
        try:
            value, end = scan(text, pos)
        except (StopIteration, ValueError, RecursionError) as err:
            if isinstance(err, StopIteration):
                where, unterminated = err.value, False
            elif isinstance(err, RecursionError):
                # A value nested deeper than the decoder goes (it takes a hostile
                # sender to make one). It is one bad record, like damaged JSON, and
                # not the end of the object: the records after it are still read.
                where, unterminated = pos, False
            else:
                where = getattr(err, "pos", pos)
                unterminated = getattr(err, "msg", "").startswith("Unterminated string")
            # An error at the very end of the window means the value is cut short,
            # not wrong, as long as there is more input to read.
            cut_short = unterminated or where >= size - 16
            if cut_short and not buf.eof and size - pos < MAX_RECORD_CHARS:
                buf.pos = pos
                buf.fill()
                continue
            if where - pos > reach and jsondepth.brackets(text, pos, where) > reach \
                    and jsondepth.opened(text, pos, where) > reach:
                # The damage lies deeper than every decoder reads. One that gives up
                # before it never meets it, so this is answered as that one answers.
                where = pos
            _damaged(buf, stats, text, pos, where)
            resync = True
            continue
        if end == size and not buf.eof:
            # The value touches the end of the window, so it may be longer than it
            # looks (a number, say). Decode it again once more input is in.
            buf.pos = pos
            buf.fill()
            continue
        if end - pos > gate:
            if size > _MARKED_CHARS:
                opened = count(text, "{", pos, end) + count(text, "[", pos, end)
            else:
                if marked is not text:
                    marked = text
                    marks = text.replace("{", "[")
                opened = count(marks, "[", pos, end)
            if opened > limit and deep(text, value, pos, end, limit):
                if opened > reach and deep(text, value, pos, end, reach):
                    # This decoder read it, and not every one does.
                    _damaged(buf, stats, text, pos, pos)
                    resync = True
                else:
                    _too_deep(buf, stats, text, pos, end)
                continue
        if array and end < size and text[end] == ",":
            end += 1
        buf.pos = end
        yield value


# -- wrapper objects -------------------------------------------------------------------


def _unwrap(values: Iterable[Any], keys: Tuple[str, ...],
            stats: ParseStats) -> Iterator[Dict[str, Any]]:
    """Yield the records among decoded JSON values, opening wrapper objects.

    A wrapper is an object in which exactly one of `keys` holds an array: the elements
    of that array are the records, and the wrapper's other members are dropped. Any
    other object is a record itself. Values and elements that are not objects are
    counted as bad.
    """
    for value in values:
        if type(value) is not dict:
            _not_an_object(stats, value)
            continue
        arrays = [value[key] for key in keys if type(value.get(key)) is list]
        if len(arrays) != 1:
            yield value
            continue
        for record in arrays[0]:
            if type(record) is dict:
                yield record
            else:
                _not_an_object(stats, record)


def _not_an_object(stats: ParseStats, value: Any) -> None:
    """Count a decoded JSON value that is not an object, and so cannot be a record."""
    stats.bad_records += 1
    if stats.on_reject is not None:
        text, cut = _value_text(value)
        stats.on_reject(NOT_AN_OBJECT, text, None, None, cut)


def _wrapper_opening(keys: Tuple[str, ...]) -> Any:
    """The regex for the start of an object whose first member is an array under one of `keys`."""
    pattern = _WRAPPER_OPENINGS.get(keys)
    if pattern is None:
        names = "|".join(re.escape(json.dumps(key)) for key in keys)
        pattern = re.compile(r"[ \t\n\r]*\{[ \t\n\r]*(?:%s)[ \t\n\r]*:[ \t\n\r]*\[" % names)
        _WRAPPER_OPENINGS[keys] = pattern
    return pattern


def _wrapped(buf: _JsonText, stats: ParseStats, keys: Tuple[str, ...]) -> Iterator[Dict[str, Any]]:
    """Yield the records of concatenated JSON values, some or all of which are wrappers.

    See `_unwrap` for what a wrapper is. A wrapper that opens the input with its array
    (`{"Records": [`), and any that directly follow it, are read element by element, so
    they may be of any size. Such a wrapper is recognised by its first member alone; the
    members after the array are read and dropped. Values after that are decoded whole.

    The input may also be one top-level array (`[{...}, {...}]`, what an export or a
    console download gives): its elements are records, or wrappers that are opened.
    """
    buf.need(_OPENING_CHARS)
    start = _WHITESPACE.match(buf.text, buf.pos).end()
    if buf.text[start:start + 1] == "[":
        buf.pos = start + 1
        for record in _unwrap(_json_values(buf, stats, array=True, whole=True), keys,
                              stats):
            yield record
        return
    opening = _wrapper_opening(keys)
    while True:
        buf.need(_OPENING_CHARS)
        opened = opening.match(buf.text, buf.pos)
        if not opened:
            break
        buf.pos = opened.end()
        for value in _json_values(buf, stats, array=True):
            if type(value) is dict:
                yield value
            else:
                _not_an_object(stats, value)
        buf.need(_OPENING_CHARS)
        after = _WRAPPER_NEXT.match(buf.text, buf.pos)
        if after is None:
            continue
        if after.group(1) == "}":
            buf.pos = after.end()
            continue
        # More members follow the array. Read them as an object of their own and drop it.
        buf.text = "{" + buf.text[after.end():]
        buf.base += after.end() - 1
        buf.pos = 0
        bad = stats.bad_records
        rest = next(_json_values(buf, stats, array=False), None)
        if rest is not None and stats.bad_records != bad:
            # Those members were malformed and skipped; this is the value that came next.
            for record in _unwrap((rest,), keys, stats):
                yield record
    for record in _unwrap(_json_values(buf, stats, array=False), keys, stats):
        yield record


# -- parsers -------------------------------------------------------------------------


def parse_jsonl(stream: BinaryIO, stats: ParseStats,
                chunk_bytes: int = CHUNK_BYTES) -> Iterator[Dict[str, Any]]:
    """One JSON object per line. Blank lines are ignored."""
    decode = _DECODE
    count = str.count
    deep = jsondepth.is_deep
    limit = jsondepth.MAX_DEPTH
    gate = 2 * limit    # a line needs two characters for every level it is deep
    before = 0  # lines of the blocks that were read to their end
    for block in _line_blocks(stream, chunk_bytes):
        lines = block.split("\n")
        # The same loop as over the list itself. Having the iterator in hand lets a
        # refused line say which line it is (`_line_number`) without counting lines.
        rest = iter(lines)
        for line in rest:
            if not line:
                continue
            try:
                record = decode(line)
                # Deeper than the limit only with more brackets than the limit: "{" is
                # written as "[" first, which is quicker than counting the two apart.
                if len(line) > gate and count(line.replace("{", "["), "[") > limit \
                        and deep(line, record, 0, None, limit):
                    raise jsondepth.TooDeep()
            except (ValueError, RecursionError):
                # RecursionError: a line nested deeper than `jsondepth.MAX_DEPTH`, or
                # than the decoder goes. It is refused like a line that is not JSON;
                # the lines after it are read.
                if line.strip():
                    stats.bad_records += 1
                    if stats.on_reject is not None:
                        stats.on_reject(INVALID_JSON, line,
                                        before + _line_number(lines, rest), None, False)
                continue
            if type(record) is dict:
                yield record
            else:
                stats.bad_records += 1
                if stats.on_reject is not None:
                    stats.on_reject(NOT_AN_OBJECT, line,
                                    before + _line_number(lines, rest), None, False)
        before += len(lines)


def _line_number(lines: List[str], rest: Iterator[str]) -> int:
    """Which of `lines`, from 1, the iterator `rest` over them handed out last."""
    return len(lines) - length_hint(rest)


def parse_json_concat(stream: BinaryIO, stats: ParseStats, chunk_bytes: int = CHUNK_BYTES,
                      unwrap: Tuple[str, ...] = ()) -> Iterator[Dict[str, Any]]:
    """JSON objects one after another, on one line or pretty-printed over many.

    unwrap: keys of wrapper objects whose array holds the records; see `parse_records`.
    """
    buf = _JsonText(stream, chunk_bytes)
    if unwrap:
        for record in _wrapped(buf, stats, unwrap):
            yield record
    else:
        for value in _json_values(buf, stats, array=False):
            if type(value) is dict:
                yield value
            else:
                _not_an_object(stats, value)
    buf.check()


def parse_json_array(stream: BinaryIO, stats: ParseStats,
                     chunk_bytes: int = CHUNK_BYTES) -> Iterator[Dict[str, Any]]:
    """One top-level JSON array of objects, read element by element."""
    buf = _JsonText(stream, chunk_bytes)
    buf.need(_OPENING_CHARS)
    start = _WHITESPACE.match(buf.text).end()
    array = buf.text[start:start + 1] == "["
    if array:
        buf.pos = start + 1
    # Without the opening bracket, read whatever objects are there. With it, read what
    # follows the array as well: the file is not done at the first `]`.
    for value in _json_values(buf, stats, array=array, whole=array):
        if type(value) is dict:
            yield value
        else:
            _not_an_object(stats, value)
    buf.check()


def parse_cloudtrail(stream: BinaryIO, stats: ParseStats, chunk_bytes: int = CHUNK_BYTES,
                     unwrap: Tuple[str, ...] = ()) -> Iterator[Dict[str, Any]]:
    """AWS CloudTrail files: `{"Records": [...]}`, yielding each element of the array.

    Several such wrappers may follow one another. Objects that are not wrapped (CloudTrail
    events delivered one per line, for example) are yielded as they are.

    unwrap: more wrapper keys to open besides `Records`; see `parse_records`.
    """
    keys = ("Records",) + tuple(key for key in unwrap if key != "Records")
    buf = _JsonText(stream, chunk_bytes)
    for record in _wrapped(buf, stats, keys):
        yield record
    buf.check()


def parse_csv(stream: BinaryIO, stats: ParseStats,
              chunk_bytes: int = CHUNK_BYTES) -> Iterator[Dict[str, Any]]:
    """Comma-separated values. The first row names the keys; every value stays a string.

    A row with fewer cells than the header leaves the missing keys out. A row with more
    cells than the header is counted as bad.
    """
    # The lines of the block being read and the iterator over them, so that a row the
    # reader refuses can be shown; see `parse_jsonl`.
    held: List[Any] = [[], iter(())]

    def lines() -> Iterator[str]:
        for block in _line_blocks(stream, chunk_bytes):
            rows = block.split("\n")
            rest = iter(rows)
            held[0], held[1] = rows, rest
            for line in rest:
                yield line + "\n"

    reader = csv.reader(lines())
    header: Optional[List[str]] = None
    while True:
        try:
            row = next(reader)
        except StopIteration:
            return
        except csv.Error:
            stats.bad_records += 1
            if stats.on_reject is not None:
                at = _line_number(held[0], held[1])  # the line the reader stopped on
                stats.on_reject(CSV_ERROR, held[0][at - 1] if at else None,
                                reader.line_num, None, False)
            continue
        if not row:
            continue
        if header is None:
            header = [name.strip() or "column_%d" % (index + 1)
                      for index, name in enumerate(row)]
            continue
        if len(row) > len(header):
            stats.bad_records += 1
            if stats.on_reject is not None:
                stats.on_reject(CSV_EXTRA_CELLS, _csv_text(row), reader.line_num, None,
                                False)
            continue
        yield dict(zip(header, row))


def _csv_text(row: List[str]) -> str:
    """The cells of a row as one CSV line again."""
    out = io.StringIO()
    csv.writer(out).writerow(row)   # with its line end, so a cell that holds one is quoted
    return out.getvalue()[:-2]


def parse_text(stream: BinaryIO, stats: ParseStats, chunk_bytes: int = CHUNK_BYTES,
               parse_line: Optional[LineParser] = None) -> Iterator[Dict[str, Any]]:
    """Plain text: each non-empty line becomes `{"message": line}`.

    parse_line: when given, each non-empty line becomes `parse_line(line)` instead. A
        line it returns None or an empty dict for is skipped (a header, a comment). A
        line it raises on, or returns anything else for, is counted as bad.
    """
    before = 0  # lines of the blocks that were read to their end
    for block in _line_blocks(stream, chunk_bytes):
        lines = block.split("\n")
        rest = iter(lines)  # see `parse_jsonl`
        for line in rest:
            if line.endswith("\r"):
                line = line[:-1]
            if not line:
                continue
            if parse_line is None:
                yield {"message": line}
                continue
            try:
                record = parse_line(line)
            except Exception:
                stats.bad_records += 1
                if stats.on_reject is not None:
                    stats.on_reject(LINE_NOT_PARSED, line,
                                    before + _line_number(lines, rest), None, False)
                continue
            if not record and (record is None or isinstance(record, dict)):
                continue
            if type(record) is dict:
                yield record
            elif isinstance(record, dict):
                yield dict(record)
            else:
                stats.bad_records += 1
                if stats.on_reject is not None:
                    stats.on_reject(LINE_NOT_PARSED, line,
                                    before + _line_number(lines, rest), None, False)
        before += len(lines)


def parse_parquet(stream: BinaryIO, stats: ParseStats,
                  chunk_bytes: int = CHUNK_BYTES) -> Iterator[Dict[str, Any]]:
    """Apache Parquet, one record per row. Needs the `pyarrow` package.

    Parquet needs random access, so the object is first copied to a temporary file;
    rows are then read a batch at a time.
    """
    parquet = _optional("pyarrow.parquet", "Parquet objects", "pyarrow")
    with tempfile.TemporaryFile() as spool:
        shutil.copyfileobj(stream, spool, chunk_bytes)
        spool.seek(0)
        for batch in parquet.ParquetFile(spool).iter_batches():
            for row in batch.to_pylist():
                yield _jsonable(row)


def _jsonable(value: Any) -> Any:
    """Replace the Parquet value types JSON lacks (times, decimals, bytes) with plain ones."""
    kind = type(value)
    if kind is dict:
        return {str(key): _jsonable(child) for key, child in value.items()}
    if kind is list or kind is tuple:
        return [_jsonable(child) for child in value]
    if value is None or kind in (str, int, float, bool):
        return value
    if isinstance(value, (datetime, date, time)):
        return value.isoformat()
    if isinstance(value, timedelta):
        return value.total_seconds()
    if isinstance(value, Decimal):
        return float(value)
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).decode("utf-8", "replace")
    return str(value)


def detect_format(head: bytes, key: str = "") -> str:
    """Guess the format from an object's first decompressed bytes and its key."""
    if head[:4] == PARQUET_MAGIC:
        return "parquet"
    name = _COMPRESSED_SUFFIX.sub("", key.lower())
    if name.endswith(".parquet"):
        return "parquet"
    if name.endswith(".csv"):
        return "csv"
    text = head.decode("utf-8", "replace").lstrip("\ufeff \t\r\n")
    if _ARRAY_OPEN.match(text):
        return "json_array"
    if text.startswith("{"):
        if _CLOUDTRAIL_OPEN.match(text):
            return "cloudtrail"
        line, newline, _ = text.partition("\n")
        if newline:
            try:
                jsondepth.loads(line, None, _DECODE)
                return "jsonl"
            except (ValueError, RecursionError):
                pass
        return "json_concat"
    return "text"


_PARSERS: Dict[str, Callable[..., Iterator[Dict[str, Any]]]] = {
    "jsonl": parse_jsonl,
    "json_array": parse_json_array,
    "json_concat": parse_json_concat,
    "cloudtrail": parse_cloudtrail,
    "csv": parse_csv,
    "text": parse_text,
    "parquet": parse_parquet,
}


_JSON_FORMATS = ("jsonl", "json_array", "json_concat", "cloudtrail")


def parse_records(stream: BinaryIO, fmt: str = "auto", key: str = "",
                  stats: Optional[ParseStats] = None, chunk_bytes: int = CHUNK_BYTES,
                  parse_line: Optional[LineParser] = None,
                  unwrap: Iterable[str] = ()) -> Iterator[Dict[str, Any]]:
    """Parse an already decompressed stream, yielding one dict per record.

    fmt: one of FORMATS. `auto` looks at the first bytes and at `key`.
    parse_line: for text, turns one line into a record; see `parse_text`.
    unwrap: for the JSON formats, keys of wrapper objects. A JSON object in which
        exactly one of these keys holds an array is replaced by the elements of that
        array: `{"records": [a, b]}` gives the records `a` and `b`.
    """
    if stats is None:
        stats = ParseStats()
    keys = (unwrap,) if isinstance(unwrap, str) else tuple(unwrap or ())
    counted = _Counted(stream, stats)
    if fmt == "auto":
        head, failure = _read_ahead(counted, SNIFF_BYTES)
        fmt = detect_format(head, key)
        counted = _Prefixed(head, counted, failure)  # type: ignore
    parser = _PARSERS.get(fmt)
    if parser is None:
        raise FormatError("unknown format %r: use one of %s" % (fmt, ", ".join(FORMATS)))
    stats.format = fmt
    if fmt == "text" and parse_line is not None:
        return parse_text(counted, stats, chunk_bytes, parse_line)
    if keys and fmt in ("json_concat", "cloudtrail"):
        return parser(counted, stats, chunk_bytes, keys)
    records = parser(counted, stats, chunk_bytes)
    if keys and fmt in _JSON_FORMATS:
        records = _unwrap(records, keys, stats)
    return records


def read_records(stream: BinaryIO, fmt: str = "auto", compression: str = "auto",
                 key: str = "", stats: Optional[ParseStats] = None,
                 chunk_bytes: int = CHUNK_BYTES, parse_line: Optional[LineParser] = None,
                 unwrap: Iterable[str] = ()) -> Iterator[Dict[str, Any]]:
    """Decompress and parse one object, yielding one dict per record.

    stream: the object's raw bytes, as returned by `ObjectStore.open`.
    stats: filled in while the records are read (`raw_bytes`, `bad_records`).
    parse_line, unwrap: see `parse_records`.
    """
    return parse_records(open_decompressed(stream, compression), fmt, key, stats, chunk_bytes,
                         parse_line, unwrap)
