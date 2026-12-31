"""One index on disk: a folder with a settings file and segment files.

    <root>/<prefix><name>/
        index.json           the settings: profile, retention, delete tasks
        <id>.tgs             segments (`segment.py`), never changed once written
        added.<id>.<size>.<identity>     the receipt of a segment of new events
                             (`receipt.py`)
        commit.<number>-<identity>       which segments are part of the index
                             (`commit.py`)
        lock                 held while segments are rewritten or merged

Readers take no lock: they list the folder, open what is new and leave out every
segment that another one names in `replaces`. Writers of new events take no lock
either: a new segment only adds, and it is part of the index from the moment its
receipt is stored (`receipt.py`). The lock serializes the things that take segments
away: a deletion, the removal of old events, a merge, and the deletion of the index.

Whoever takes segments away says so in a commit record (`commit.py`), and what it
wrote in their place is part of the index only from that record on (`IndexFolder.remove`
and `retire` write it; `survey` reads by it). A segment the record names has to be
there: a search of an index that has lost one fails and does not answer with what is
left. Segments of new events are added to the record a little later (`seal`); until
then their receipts stand for them in the same way.

An index says in its settings (`"commits"`) that it has gone by records since it was
created, and its first record, which names no segment, is written before those settings
are. Such an index always has a record: one that has none has lost it, and is not read
(`survey`), because without the record nothing tells a segment that is part of the index
from one that is not. An index from before there were records has no record and no such
entry: it is read by what its segments say, as it always was, until its first rewrite
writes a record.

Every creation of an index has an identity of its own (`"uid"` in the settings), and a
segment says in its footer which one it was written for. A segment that names another
one is not part of the index: it is what a deleted index of the same name left behind
when its files could not all be removed, or what a writer that outlived that index
wrote after the name was used again. Readers leave such a segment out, and whoever
holds the lock removes it (`IndexFolder.sweep`). An index from before there were
identities has none, its segments name none, and it is read as it always was.

An index in a bucket has the same objects under the same names, and `IndexBucket`
(`remote.py`) is this class with the file operations replaced by requests.

`Formats` is the pair of byte formats in use, the chunk codec and the token index. The
compact ones are `codec.py` and `tokenindex.py`; `reference.py` holds plain ones, used
when those modules are missing or `TRAILGREP_CHUNK_REFERENCE=1` is set. What is read
is recognized by its first bytes, so an index may hold both.
"""

from __future__ import annotations

import contextlib
import errno
import json
import os
import shutil
import stat
import threading
import time
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple

from ... import measurements
from .. import EngineError, engine_index_id
from . import reference
from .commit import Commit, name_of, number_of, parts_of, tag_of
from .receipt import PENDING, VOID, cancelled, voided_among, voided_in, voided_lines
from .receipt import voided_name
from .receipt import name_of as receipt_name
from .receipt import parts_of as receipt_parts
from .segment import (SUFFIX, ChunkInfo, Segment, Vanished, original_segment_id, sync_folder,
                      write_segment)

try:
    import fcntl
except ImportError:  # pragma: no cover - not on Windows
    fcntl = None  # type: ignore

__all__ = ["Formats", "IndexFolder", "Survey", "REFERENCE_VARIABLE", "META_FILE", "CURRENT",
           "uid_of", "by_record", "by_receipt", "SEAL_VARIABLE", "DEFAULT_SEAL_SECONDS",
           "FOLDER_SEAL_SECONDS", "SEAL_SECONDS", "STALE_SECONDS", "RECEIPTS_VARIABLE",
           "RECEIPTS", "COMMITS", "UNACKED_VARIABLE", "DEFAULT_UNACKED_SECONDS",
           "UNACKED_SECONDS", "VOID_SECONDS", "KEPT_MOST", "UNACKED_AFTER",
           "ADOPT", "DROP", "LISTING_TRIES", "LOOKS", "RECEIPT_LOOKS", "ABSENT", "APART",
           "LATE", "RECEIPT_WAIT_VARIABLE",
           "DEFAULT_RECEIPT_WAIT_SECONDS", "RECEIPT_WAIT_MOST", "RECEIPT_WAIT_SECONDS",
           "RECEIPT_FIRST_PAUSE", "RECEIPT_LONGEST_PAUSE",
           "SETTINGS_LOOKS_VARIABLE", "DEFAULT_SETTINGS_LOOKS", "SETTINGS_LOOKS",
           "SETTINGS_PAUSE_VARIABLE", "DEFAULT_SETTINGS_PAUSE", "SETTINGS_PAUSE", "asked",
           "settings_stored", "settings_text",
           "COMPRESSION_VARIABLE", "DEFLATE_WITHIN_VARIABLE", "DEFLATE_WITHIN_MOST",
           "WRITE_THREADS_VARIABLE", "WRITE_THREADS_MOST", "WRITE_AUTO_THREADS_VARIABLE",
           "WRITE_AUTO_THREADS", "WRITE_THREAD_BYTES_VARIABLE", "WRITE_THREAD_BYTES",
           "WRITE_THREAD_BYTES_MOST", "NATIVE_WRITE_VARIABLE", "NATIVE_WRITE_MODES"]

REFERENCE_VARIABLE = "TRAILGREP_CHUNK_REFERENCE"
COMPRESSION_VARIABLE = "TRAILGREP_CHUNK_COMPRESSION"
#: With `auto` compression: a stream of a new chunk is deflated when that is at most
#: this many percent larger than LZMA2, which is read several times slower. Not set,
#: the codec's own share is used (30 percent).
DEFLATE_WITHIN_VARIABLE = "TRAILGREP_CHUNK_DEFLATE_WITHIN"
DEFLATE_WITHIN_MOST = 1000.0
#: Whether new chunks are written by the native writer where the native reader is
#: used: `auto` or `off`. Read here as well as in `native`, so that a value that is
#: neither is refused whichever reader and format are in use.
NATIVE_WRITE_VARIABLE = "TRAILGREP_CHUNK_NATIVE_WRITE"
NATIVE_WRITE_MODES = ("auto", "off")
#: On how many threads the native writer writes a large chunk: `auto` (as many as the
#: process may use, `TRAILGREP_CHUNK_WRITE_THREADS_AUTO` at most) or a number from 1
#: up. The bytes of a chunk do not depend on it.
WRITE_THREADS_VARIABLE = "TRAILGREP_CHUNK_WRITE_THREADS"
WRITE_THREADS_MOST = 64
#: The most threads `auto` takes: a number from 1 to `WRITE_THREADS_MOST`.
WRITE_AUTO_THREADS_VARIABLE = "TRAILGREP_CHUNK_WRITE_THREADS_AUTO"
WRITE_AUTO_THREADS = 4
#: A chunk whose groups hold fewer bytes of text than this is written on one thread,
#: whatever the two above say: starting threads would cost more than they save.
WRITE_THREAD_BYTES_VARIABLE = "TRAILGREP_CHUNK_WRITE_THREAD_BYTES"
WRITE_THREAD_BYTES = 1 << 18
WRITE_THREAD_BYTES_MOST = 1 << 31
META_FILE = "index.json"
#: In a folder: the name the settings of an index have from the moment it is being
#: deleted until its folder is gone (`IndexFolder.destroy`).
GONE_FILE = "index.gone"
#: How many segment ids an error that names segments names at most.
HELD_NAMED = 3
LOCK_FILE = "lock"
_REFERENCE_CHUNK = b"TGR1"
_REFERENCE_INDEX = b"TGX0"
#: A temporary file older than this was left by a writer that died, and so was a
#: rewritten segment of this age that no commit record names.
STALE_SECONDS = 3600.0
#: Seconds a segment of new events may be stored before a commit record names it.
SEAL_VARIABLE = "TRAILGREP_CHUNK_SEAL_SECONDS"
#: When the variable is not set: in a bucket, where naming a segment takes the lease of
#: the index and three requests, a minute; in a folder, where it is one small file, none.
DEFAULT_SEAL_SECONDS = 60.0
FOLDER_SEAL_SECONDS = 0.0


def _seal_seconds() -> Optional[float]:
    """`TRAILGREP_CHUNK_SEAL_SECONDS`, read once when the program starts: 0 to 86,400
    seconds. None when it is not set or is no number: an index in a folder and one in
    a bucket then each have their own (`IndexFolder.seal_wait`)."""
    text = os.environ.get(SEAL_VARIABLE, "").strip()
    try:
        found = float(text) if text else None
    except ValueError:
        found = None
    if found is None or found != found:
        return None
    return max(0.0, min(found, 86400.0))


#: A segment of new events is named in the commit record of its index once it is this
#: old, by the next writer that finds the lock free (`IndexFolder.seal`); a rewrite
#: names every segment there is at once. Until a record names a segment, its loss
#: cannot be told from its never having been written. None: `seal_wait` of the index.
SEAL_SECONDS: Optional[float] = _seal_seconds()
#: How many times `IndexFolder` lists its folder for one look when a receipt goes while
#: the listing is read (`IndexFolder._entries`).
LISTING_TRIES = 8
#: How many looks `IndexFolder.survey` takes at an index that changes while it looks:
#: a look is taken again when what it read went meanwhile, and when it shows a segment
#: without a receipt and was read across a commit (`IndexFolder._gaps`).
LOOKS = 8
#: How many looks a reader takes at an index because a receipt that its look did not
#: have is there when it is asked for once more afterwards (`IndexFolder.left_out`):
#: the first look and three more. A search is run again with each of them. After the
#: last, the reader says that its answer is not whole.
RECEIPT_LOOKS = 4
#: What `IndexFolder.left_out` says of a segment a reader left out of what it read
#: because its look had no receipt for it. `ABSENT`: it has none now either, and no
#: commit record speaks for it. `APART`: its receipt is there and is a reservation or
#: the proof of a cancellation, so its events were not acknowledged. `LATE`: its
#: receipt says "published", or a commit record speaks for it by now.
ABSENT, APART, LATE = "absent", "apart", "late"
#: How many of the files a folder does not list are named when a look gives up on it.
UNLISTED_NAMED = 3
#: When a listing shows no commit record of an index that had one: how many records
#: after the newest this process has read are asked for by their names
#: (`IndexFolder._unlisted`). A reader is behind by the commits since its last look.
RECORDS_AHEAD = 16
#: For `IndexFolder.write`: the segment is written for the index as it is now.
CURRENT: Any = object()
#: Whether an index that is created goes by receipts (`receipt.py`): `0` switches them
#: off, and a new index is then as indexes were before there were receipts. An index
#: keeps what it was created with.
RECEIPTS_VARIABLE = "TRAILGREP_CHUNK_RECEIPTS"


def _receipts() -> bool:
    """`TRAILGREP_CHUNK_RECEIPTS`, read once when the program starts: on unless it is
    `0`, `off`, `no` or `false`."""
    return os.environ.get(RECEIPTS_VARIABLE, "").strip().lower() not in (
        "0", "off", "no", "false")


RECEIPTS: bool = _receipts()
#: Seconds a segment of new events that has no receipt of any kind is kept before it is
#: removed (`Survey.unacked`). It is most often what a writer left that was stopped
#: between its two writes, and it is also what a segment looks like whose receipt was
#: lost: so it is kept much longer than other leftovers, for `repair` to look at.
UNACKED_VARIABLE = "TRAILGREP_CHUNK_UNACKED_SECONDS"
DEFAULT_UNACKED_SECONDS = 7 * 86400.0
#: The longest a segment without a receipt is kept: ten years.
KEPT_MOST = 3650 * 86400.0
#: A segment without a receipt that is younger than this is being written: its receipt
#: is on its way, and `repair` leaves it alone.
UNACKED_AFTER = 120.0
#: What `repair` is told to do with the segments that have no receipt.
ADOPT, DROP = "adopt", "drop"


def _unacked_seconds() -> float:
    """`TRAILGREP_CHUNK_UNACKED_SECONDS`, read once when the program starts: from
    `STALE_SECONDS` to ten years; the default when it is not set or is no number."""
    text = os.environ.get(UNACKED_VARIABLE, "").strip()
    try:
        found = float(text) if text else DEFAULT_UNACKED_SECONDS
    except ValueError:
        found = DEFAULT_UNACKED_SECONDS
    if found != found:
        found = DEFAULT_UNACKED_SECONDS
    return max(STALE_SECONDS, min(found, KEPT_MOST))


UNACKED_SECONDS: float = _unacked_seconds()
#: A void receipt is the proof that a publication was cancelled (`receipt.py`), and
#: the proof is never dropped: the writer of the publication, or whoever took its
#: work, is told what became of it however late it asks. A void receipt that is this
#: old, and whose segment is gone, is put away: its name goes into the one record of
#: the cancelled publications of the index, and the receipt is removed
#: (`IndexFolder._put_away`). The age changes where the proof is kept and nothing
#: that anyone is told, so it has no setting of its own: it is the time a segment
#: without a receipt is kept.
VOID_SECONDS: float = UNACKED_SECONDS
#: How long a writer goes on looking for the reservation of a receipt it has just
#: made, when the folder says the file is not there (`IndexFolder._publish_receipt`).
#: A shared or a network folder can say so for a moment of a file this process linked
#: into it a few milliseconds before: the shared folders of Docker Desktop do, about
#: once in 1,500 publications. A writer that took the answer at its word went on to
#: ask what had become of its publication, and that question settles a publication
#: nobody finishes by cancelling it: the writer cancelled its own. `0` looks once.
RECEIPT_WAIT_VARIABLE = "TRAILGREP_CHUNK_RECEIPT_WAIT_SECONDS"
DEFAULT_RECEIPT_WAIT_SECONDS = 1.0
RECEIPT_WAIT_MOST = 60.0
#: The pause before the second look, and the longest pause between two looks: each
#: pause is twice the one before it.
RECEIPT_FIRST_PAUSE = 0.001
RECEIPT_LONGEST_PAUSE = 0.05


def _receipt_wait_seconds() -> float:
    """`TRAILGREP_CHUNK_RECEIPT_WAIT_SECONDS`, read once when the program starts: from
    0 to `RECEIPT_WAIT_MOST`; the default when it is not set or is no number."""
    text = os.environ.get(RECEIPT_WAIT_VARIABLE, "").strip()
    try:
        found = float(text) if text else DEFAULT_RECEIPT_WAIT_SECONDS
    except ValueError:
        found = DEFAULT_RECEIPT_WAIT_SECONDS
    if found != found:
        found = DEFAULT_RECEIPT_WAIT_SECONDS
    return max(0.0, min(found, RECEIPT_WAIT_MOST))


RECEIPT_WAIT_SECONDS: float = _receipt_wait_seconds()


#: How many times the file system is asked for the settings of an index, for its
#: folder or for the folder of the engine before the engine believes that there is none,
#: or gives up on an error (`asked`). The lock of an index is asked for as often
#: (`IndexFolder._lock_file`), and a creation that is overtaken starts as many times
#: (`ChunkEngine.create_index`).
SETTINGS_LOOKS_VARIABLE = "TRAILGREP_CHUNK_SETTINGS_LOOKS"
DEFAULT_SETTINGS_LOOKS = 3
#: Seconds before it is asked again after an answer that settled nothing: an error, or
#: "no such file" for a file its folder lists.
SETTINGS_PAUSE_VARIABLE = "TRAILGREP_CHUNK_SETTINGS_PAUSE"
DEFAULT_SETTINGS_PAUSE = 0.05


def _settings_looks() -> int:
    """`TRAILGREP_CHUNK_SETTINGS_LOOKS`, read once when the program starts: from 2 to
    20; the default when it is not set or is no whole number. One look would be no
    second question at all."""
    text = os.environ.get(SETTINGS_LOOKS_VARIABLE, "").strip()
    try:
        found = int(text) if text else DEFAULT_SETTINGS_LOOKS
    except ValueError:
        found = DEFAULT_SETTINGS_LOOKS
    return max(2, min(found, 20))


def _settings_pause() -> float:
    """`TRAILGREP_CHUNK_SETTINGS_PAUSE`, read once when the program starts: from 0 to
    5 seconds; the default when it is not set or is no number."""
    text = os.environ.get(SETTINGS_PAUSE_VARIABLE, "").strip()
    try:
        found = float(text) if text else DEFAULT_SETTINGS_PAUSE
    except ValueError:
        found = DEFAULT_SETTINGS_PAUSE
    if found != found:
        found = DEFAULT_SETTINGS_PAUSE
    return max(0.0, min(found, 5.0))


SETTINGS_LOOKS: int = _settings_looks()
SETTINGS_PAUSE: float = _settings_pause()


def _in_listing(path: str) -> bool:
    """For `asked`: whether the folder a file is in lists it. A folder that is not
    there, or that this process may not list, lists nothing."""
    try:
        return os.path.basename(path) in os.listdir(os.path.dirname(path))
    except (FileNotFoundError, NotADirectoryError, PermissionError):
        return False


def asked(path: str, ask: Callable[[str], Any], failing: str,
          lists: Callable[[str], bool] = _in_listing) -> Any:
    """What `ask(path)` returns, for a file or folder that says whether there is an
    index: its settings, its folder, the lock in it, the folder of the engine.
    `FileNotFoundError` when there is none. `lists(path)` says whether a listing
    shows it; in a bucket both are requests (`IndexBucket._settings_text`).

    "No such file" is the answer of one moment. A shared file system gives it now and
    then for a file that is there (a name it looked up before the file was made, a
    file that is being replaced, an answer that came late), and any other error can be
    over a moment later. Taken as it came, one such answer was "there is no such
    index" for an index that holds events: a search of it answered nothing and said
    so exactly, a merge wrote a commit record for no index and removed what it had
    merged, a deletion removed nothing and said it was done, and the index was
    created again over itself.

    So it is asked `SETTINGS_LOOKS` times. An answer that comes is the answer. "No
    such file" is one only when it is given every time and no listing shows the file
    either, any of those times. Anything else settles nothing, and is asked again
    `SETTINGS_PAUSE` seconds later. When the last look has not settled it this raises
    an `EngineError` that is no 404, which starts with `failing`: the caller fails,
    and concludes nothing about the index.

    A file that is made between the question of the last look and its listing is
    listed and was not there: that look is asked once more. Without that, one of six
    processes that created an index at the same moment failed with "could not be
    found out" for the settings another one linked into place just then."""
    doubt, looks, came = "", SETTINGS_LOOKS, False
    for left in range(SETTINGS_LOOKS, -1, -1):
        if not left:
            if not came:
                break
            looks += 1                   # listed at the last look, and not there before
        unsure, came = "", False
        try:
            return ask(path)
        except (FileNotFoundError, NotADirectoryError) as err:
            try:
                if lists(path):
                    came = left == 1
                    unsure = "%s, and a listing shows it" % (err,)
            except OSError as other:
                unsure = "%s, and what holds it cannot be listed: %s" % (err, other)
        except OSError as err:
            unsure = str(err)
        if unsure:
            doubt = unsure
            if (left > 1 or came) and SETTINGS_PAUSE > 0:
                time.sleep(SETTINGS_PAUSE)
    if not doubt:
        raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), path)
    raise EngineError("chunk engine: %s: %s. It was asked %d times; whether it is there "
                      "could not be found out, so nothing was concluded from it and "
                      "nothing was changed. Run the call again."
                      % (failing, doubt, looks))


def settings_text(path: str) -> str:
    """For `asked`: the text of a settings file."""
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read()


def settings_stored(path: str, name: str) -> bool:
    """Whether the settings file `path` of the index `name` is there, which is what
    makes it an index. False only when the file system says so each time it is asked
    and the folder does not list the file; an `EngineError` when it cannot be found
    out (`asked`). An error was once taken for "no": the index was left out of a
    search over a pattern, deleted without anything being deleted, and created again
    over itself."""
    try:
        found = asked(path, os.stat, "the settings of the index %s cannot be looked at"
                      % (name,))
    except FileNotFoundError:
        return False
    return stat.S_ISREG(found.st_mode)


def COMMITS() -> int:  # noqa: N802 - reads as the constant it stands for
    """What a new index says under `"commits"` in its settings: 2, it goes by commit
    records and by receipts; 1, by records only (`RECEIPTS` is off)."""
    return 2 if RECEIPTS else 1


def uid_of(meta: Any) -> Optional[str]:
    """The identity of an index, from its settings; None when it has none (an index
    made before indexes had one)."""
    found = meta.get("uid") if isinstance(meta, dict) else None
    return found if isinstance(found, str) and found else None


def by_record(meta: Any) -> bool:
    """Whether an index has gone by commit records since it was created (`"commits"`
    in its settings). Such an index has had a record from before its settings were
    written, and a segment that replaces others is part of it only when the record
    names it."""
    return isinstance(meta, dict) and bool(meta.get("commits"))


def by_receipt(meta: Any) -> bool:
    """Whether a segment of new events is part of an index only from its receipt on
    (`receipt.py`): the index has gone by receipts since it was created (`"commits":
    2` in its settings)."""
    found = meta.get("commits") if isinstance(meta, dict) else None
    return isinstance(found, int) and not isinstance(found, bool) and found >= 2


def _count(name: str, low: int, high: int, default: int, also: str = "") -> int:
    """The whole number the variable `name` holds, from `low` to `high`; `default`
    when it is not set or holds the word `also`. Anything else is an `EngineError`,
    whatever else is set: a digit of another script, which `str.isdigit` takes and
    `int` does not, as much as a number out of range."""
    text = os.environ.get(name, "").strip().lower()
    if not text or (also and text == also):
        return default
    if text.isascii() and text.isdigit() and len(text) <= 12 and low <= int(text) <= high:
        return int(text)
    raise EngineError("chunk engine: %s must be %sa number from %d to %d, got %r"
                      % (name, also + " or " if also else "", low, high, text))


def _native_reader() -> Any:
    """The chunk reader in native code (`native`, a library written in Rust), when
    `TRAILGREP_CHUNK_NATIVE` allows it and the library can be loaded; None when chunks
    are read by the Python reader. `require` without a library is an error, and so is a
    value of the variable that is none of `auto`, `off` and `require`."""
    try:
        from . import native
    except ImportError:
        return None
    try:
        return native if native.available() else None
    except (native.NativeError, ValueError) as err:
        raise EngineError("chunk engine: %s" % (err,))


class Formats(object):
    """The chunk codec and the token index the engine writes with, and the readers for
    everything it may find.

    use_native: True reads chunks with the native reader and fails without it, False
    reads them with the Python reader; None (the default) does what
    `TRAILGREP_CHUNK_NATIVE` says. Where the native reader is used, new chunks are
    written by the native writer as well, unless `TRAILGREP_CHUNK_NATIVE_WRITE` is
    `off`. The events that come back never depend on either: both readers read what
    both writers write and give the same answers."""

    def __init__(self, use_reference: Optional[bool] = None,
                 use_native: Optional[bool] = None) -> None:
        if use_reference is None:
            use_reference = os.environ.get(REFERENCE_VARIABLE, "").strip() == "1"
        codec: Any = reference
        index: Any = reference
        if not use_reference:
            try:
                from . import codec as compact_codec
                codec = compact_codec
            except ImportError:
                pass
            try:
                from . import tokenindex as compact_index
                index = compact_index
            except ImportError:
                pass
        self.compression = os.environ.get(COMPRESSION_VARIABLE, "").strip().lower() or "auto"
        if self.compression not in ("auto", "deflate"):
            raise EngineError("chunk engine: %s must be auto or deflate, got %r"
                              % (COMPRESSION_VARIABLE, self.compression))
        #: The share by which a deflated stream may be larger than LZMA2 and still be
        #: written (0.3 is 30 percent), or None for the share of the codec.
        self.deflate_within: Optional[float] = None
        text = os.environ.get(DEFLATE_WITHIN_VARIABLE, "").strip()
        if text:
            try:
                percent = float(text)
            except ValueError:
                percent = -1.0
            if not 0.0 <= percent <= DEFLATE_WITHIN_MOST:
                raise EngineError("chunk engine: %s must be a percentage from 0 to %d, got %r"
                                  % (DEFLATE_WITHIN_VARIABLE, DEFLATE_WITHIN_MOST, text))
            self.deflate_within = percent / 100.0
        self.codec = codec
        self.index = index
        self.compact = codec is not reference and index is not reference
        #: The module that reads the chunks of the compact codec in native code, or
        #: None: the Python reader of `codec` reads them.
        self.native: Any = None
        if codec is not reference and use_native is not False:
            if use_native:
                from . import native
                try:
                    native.library_path()
                except native.NativeError as err:
                    raise EngineError("chunk engine: %s" % (err,))
                self.native = native
            else:
                self.native = _native_reader()
        #: The module that writes the chunks of the compact codec in native code, or
        #: None: `codec.encode_chunk` writes them.
        self.writer: Any = None
        # What says how chunks are written is checked whether or not this process
        # writes them natively: a value that is wrong is wrong in every setup.
        #: On how many threads it writes a large chunk; 0 leaves it to the writer,
        #: which then takes `write_auto_threads` at most.
        self.write_threads = _count(WRITE_THREADS_VARIABLE, 1, WRITE_THREADS_MOST, 0, "auto")
        self.write_auto_threads = _count(WRITE_AUTO_THREADS_VARIABLE, 1, WRITE_THREADS_MOST,
                                         WRITE_AUTO_THREADS)
        #: The bytes of text in the groups of a chunk from which it is written on
        #: more than one thread.
        self.write_thread_bytes = _count(WRITE_THREAD_BYTES_VARIABLE, 0,
                                         WRITE_THREAD_BYTES_MOST, WRITE_THREAD_BYTES)
        asked = os.environ.get(NATIVE_WRITE_VARIABLE, "").strip().lower() or "auto"
        if asked not in NATIVE_WRITE_MODES:
            raise EngineError("chunk engine: %s must be one of %s, got %r"
                              % (NATIVE_WRITE_VARIABLE, ", ".join(NATIVE_WRITE_MODES), asked))
        if self.native is not None and asked != "off":
            try:
                if self.native.can_write():
                    self.writer = self.native
            except self.native.NativeError as err:
                raise EngineError("chunk engine: %s" % (err,))
        self.token_hash: Callable[[str], int] = index.token_hash
        self.build: Callable[[Sequence[Any]], bytes] = index.build
        #: What reads a token index that is cut into slices without reading all of it
        #: (`SlicedIndex(data)`, `open_parts(end, size, fetch)`); None when the index
        #: format in use has no slices.
        self.sliced: Any = index if hasattr(index, "open_parts") else None

    @property
    def reader(self) -> str:
        """What reads a chunk that is written now: `native` (the library written in
        Rust), `python` (the reader of the compact codec), or `reference` (the reference
        format, which only its own Python code reads)."""
        if self.codec is reference:
            return "reference"
        return "native" if self.native is not None else "python"

    @property
    def chunk_writer(self) -> str:
        """What writes a new chunk: `native` (the library written in Rust), `python`
        (the writer of the compact codec), or `reference`."""
        if self.codec is reference:
            return "reference"
        return "native" if self.writer is not None else "python"

    def encode(self, rows: Sequence[Dict[str, Any]], effort: str = "dense",
               plain: bool = False, texts: Optional[Sequence[bytes]] = None) -> bytes:
        """The bytes of one chunk. The native writer may write rows that hold nothing
        but what JSON has, and it is told so in one of two ways. `texts` is the JSON
        text of each row as it was when the engine took its event
        (`rows.Prepared.text`): the chunk is written from that text, so what a caller
        does to an event afterwards does not reach it. `plain` says it of rows that
        are the engine's own (rows that were read from a chunk). The native writer
        leaves some chunks to the Python writer, which also writes all the others."""
        if self.codec is reference:
            return self.codec.encode_chunk(rows, effort)
        options: Dict[str, Any] = {}
        if self.compression == "deflate":
            options["deflate_only"] = True
        elif self.deflate_within is not None:
            options["deflate_within"] = self.deflate_within
        if self.writer is not None and (plain or texts is not None):
            blob = self.writer.encode_chunk(
                rows, effort, threads=self.write_threads, texts=texts,
                auto_threads=self.write_auto_threads, thread_bytes=self.write_thread_bytes,
                **options)
            if blob is not None:
                return blob
        return self.codec.encode_chunk(rows, effort, **options)

    def decode(self, data: Any) -> Any:
        try:
            if bytes(data[:4]) == _REFERENCE_CHUNK:
                return reference.decode_chunk(data)
            if self.native is not None:
                return self.native.decode_chunk(data)
            return self.codec.decode_chunk(data)
        except ValueError as err:
            raise EngineError("chunk engine: a chunk cannot be read: %s" % err)

    def open_index(self, data: Any) -> Any:
        if bytes(data[:4]) == _REFERENCE_INDEX:
            return reference.TokenIndex(data)
        return getattr(self.index, "open_index", self.index.TokenIndex)(data)

    def index_end(self, data: Any) -> int:
        """How many bytes at the end of a token index say where its slices are; 0 for
        an index that is not cut into slices. A segment keeps the number in its footer,
        and a search of a segment in a bucket reads the index slice by slice."""
        if not len(data):
            return 0
        measure = getattr(self._module_of(data), "end_bytes", None)
        return int(measure(data)) if measure is not None else 0

    def cuts(self) -> bool:
        """True when a token index written now is cut into slices once it is large."""
        return self.sliced is not None and getattr(self.sliced, "SLICE_PAIRS", 0) > 0

    def _module_of(self, data: Any) -> Any:
        return reference if bytes(data[:4]) == _REFERENCE_INDEX else self.index

    def merge(self, indexes: Sequence[Any]) -> Optional[bytes]:
        """One index over the chunks of several, in order; None when they are not all
        in one format (the caller then builds the index again from the rows)."""
        modules = set(id(self._module_of(data)) for data in indexes)
        if len(modules) != 1:
            return None
        return self._module_of(indexes[0]).merge(list(indexes))

    def remap(self, data: Any, mapping: Sequence[int], chunk_count: int) -> Optional[bytes]:
        module = self._module_of(data)
        remap = getattr(module, "remap", None)
        return remap(data, mapping, chunk_count) if remap is not None else None


class Survey(object):
    """One look at an index (`IndexFolder.survey`).

    found: the segments of the index, oldest first: those that hold its events and
        those another one has replaced or the commit record says are removed, which
        are still stored.
    strange: segments written for another index of this name (`IndexFolder.strangers`).
    loose: segments that replace others and that no commit record names: a rewrite
        whose upload came late, or what a rewrite that failed left. In an index that
        goes by receipts, also segments of new events that have no receipt: an upload
        whose call did not get as far, or came late. They are not part of the index,
        and what they would replace is read.
    unacked: of `loose`, the segments of new events that have no receipt of any kind,
        not a void one either. Their writer was stopped between the segment and its
        receipt, or both of its requests failed and the upload arrived, or the receipt
        was lost: which, nothing that is stored says. They are kept for
        `UNACKED_SECONDS` and `repair` can take them in.
    removed: the ids the commit record says are no longer part of the index, and
        those of the segments of new events that a segment of the index has taken
        the place of since (`IndexFolder._merged`).
    record: the commit record the look went by; None when the index has none.
    records: the commit records that are stored, whatever index they are for, in the
        order of their numbers: `(number, name)`. `numbers` is their numbers.
    acks: the receipts that stand, `{segment id: size}`, and `receipts`, their names
        by segment id. Empty in an index that does not go by receipts.
    spare: names of receipts that have done their work: the record names their
        segment, or says it is removed.
    stray: names of receipts that stand for nothing here: of another index of the
        name, and every one in an index that does not go by receipts. `voids`: names
        of void receipts of this index (`receipt.VOID`).
    lost: ids the record or a receipt names that are not stored; resized: ids whose
        segment is not of the size the record or the receipt says. Empty unless the
        look was told to go on (`repair`).
    unread: the record could not be read, or an index that goes by records has none,
        and the look was told to go on: the segments are taken by what they say.
    doubted: the look has segments in `unacked` and was read across a commit every
        time it was taken (`IndexFolder._gaps`): one of them may be a segment that is
        published. A search that goes by it says its answer is partial.
    assumed: with `unread`, in an index that goes by receipts: the segments of new
        events among `found` that no receipt stands for. The record that is lost may
        have named them, or they never were part of the index: nothing that is
        stored says which.
    """

    __slots__ = ("found", "strange", "loose", "removed", "record", "records", "uid",
                 "lost", "resized", "unread", "acks", "receipts", "spare", "stray", "voids",
                 "unacked", "publishing", "doubted", "assumed")

    def __init__(self, found: List[Segment], strange: List[Segment], loose: List[Segment],
                 removed: Any, record: Optional[Commit], records: Sequence[Tuple[int, str]],
                 uid: Optional[str]) -> None:
        self.found = found
        self.strange = strange
        self.loose = loose
        self.removed = frozenset(removed)
        self.record = record
        self.records = sorted(records)
        self.uid = uid
        self.lost: List[str] = []
        self.resized: List[str] = []
        self.unread = False
        self.acks: Dict[str, int] = {}
        self.receipts: Dict[str, str] = {}
        self.spare: List[str] = []
        self.stray: List[str] = []
        self.voids: List[str] = []
        self.publishing: Dict[str, str] = {}
        self.unacked: List[Segment] = []
        self.doubted = False
        self.assumed: List[Segment] = []

    @property
    def numbers(self) -> List[int]:
        """The numbers of the commit records that are stored, in order."""
        return [number for number, _ in self.records]

    @property
    def newest(self) -> int:
        """The number of the newest commit record that is stored; 0 when there is none."""
        return self.records[-1][0] if self.records else 0

    def live(self) -> List[Segment]:
        """The segments a search reads: those no other one replaces and the record
        does not say are removed."""
        replaced = set(name for segment in self.found for name in segment.replaces)
        return [segment for segment in self.found
                if segment.id not in replaced and segment.id not in self.removed]

    def unsealed(self) -> List[Segment]:
        """The live segments no commit record names yet: segments of new events."""
        named = self.record.segments if self.record is not None else {}
        return [segment for segment in self.live() if segment.id not in named]

    def confirms(self, segment_ids: Sequence[str]) -> bool:
        """Whether the view proves every input was published. Only live replacements
        count as evidence of a merge. An abandoned rewrite proves nothing."""
        wanted = set(segment_ids)
        if not wanted:
            return False
        wanted.difference_update(self.removed)
        for segment in self.live():
            wanted.discard(segment.id)
            wanted.difference_update(segment.replaces)
        return not wanted or self.confirms_replacements(list(wanted))

    def confirms_replacements(self, segment_ids: Sequence[str]) -> bool:
        """Prove publication from a live, committed rewrite in this generation.

        A second merge drops the first merge's `replaces` list. The original event
        numbers survive, either on intact chunks or in the origins of rebuilt ones.
        Only an actual surviving event can witness an older write.
        """
        wanted = set(segment_ids)
        if not wanted or self.record is None or self.record.index != self.uid:
            return False
        for segment in self.live():
            if not segment.replaces or segment.index_uid != self.uid \
                    or self.record.segments.get(segment.id) != segment.size:
                continue
            wanted.difference_update(segment.replaces)
            if not wanted:
                return True
            for chunk in segment.chunks:
                if not chunk.rows:
                    continue
                for number in chunk.origins if chunk.origins is not None else (chunk.uid,):
                    origin = original_segment_id(number)
                    if origin is not None and origin in wanted:
                        wanted.remove(origin)
                        if not wanted:
                            return True
        return False


def _others(looked: Survey) -> List[str]:
    """The names of the commit records a look found that the index is not read by:
    older ones, and ones of another index of the name, whatever their number. The one
    the index is read by is never among them."""
    keep = looked.record.number if looked.record is not None else None
    own = ("", tag_of(looked.uid))
    return [name for number, name in looked.records
            if number != keep or (parts_of(name) or (0, ""))[1] not in own]


def _linked(temporary: str, final: str) -> bool:
    """Whether `final` is the file that was written as `temporary`: a link that the
    folder says failed because the name is taken has taken it itself. A folder that
    is mounted over a network can answer so when it carries a request out twice."""
    try:
        return os.path.samefile(temporary, final)
    except OSError:
        return False


class SettingsLost(EngineError):
    """`create_index` found the events of an index without its settings, and no mark
    of a deletion: it refuses, and does not start over (`settings_lost`)."""


def settings_lost(name: str, held: Sequence[str]) -> SettingsLost:
    """What `create_index` says of a name under which segments are stored that a
    commit record names, and no settings. Creating the index once answered as for a
    new one and removed them: every event of an index whose copy came without
    `index.json`."""
    return SettingsLost(
        "chunk engine: the index %r was not created: its settings (%s) are missing "
        "while a commit record names %d stored segment%s (%s%s), and nothing says "
        "that the index was deleted. They hold events, and creating the index anew "
        "would remove them. Nothing was changed. Put %s back from where the segments "
        "came from and the index is whole; see what is stored with: trailgrep engine "
        "verify" % (name, META_FILE, len(held), "" if len(held) == 1 else "s",
                    ", ".join(held[:HELD_NAMED]),
                    " and %d more" % (len(held) - HELD_NAMED,)
                    if len(held) > HELD_NAMED else "", META_FILE), status=409)


def _drop(temporary: str) -> None:
    """Remove a temporary file whose content is in place under its own name, or is
    not needed. One that cannot be removed now is left for `IndexFolder.sweep`."""
    try:
        os.unlink(temporary)
    except OSError:
        pass


class IndexFolder(object):
    """The folder of one index. It keeps the segments it has opened; a call to `live`
    looks at the folder again."""

    #: How old a segment of new events gets before a commit record names it, when
    #: `TRAILGREP_CHUNK_SEAL_SECONDS` does not say: in a folder it is named by the
    #: call that stored it, when that call finds the lock free.
    seal_wait = FOLDER_SEAL_SECONDS

    def __init__(self, root: str, name: str, formats: Formats) -> None:
        self.name = name
        self.path = os.path.join(root, engine_index_id(name))
        self.formats = formats
        self._open: Dict[str, Segment] = {}
        self._guard = threading.Lock()
        self._begin()

    def _begin(self) -> None:
        """What every kind of index keeps of its looks and of the lock it holds."""
        #: The segments the last look found that were written for another index of
        #: this name (`strangers`), and those no commit record names (`Survey.loose`).
        self._strange: List[Segment] = []
        self._loose: List[Segment] = []
        #: The receipts the last look found that nothing needs (`Survey.spare`,
        #: `Survey.stray`), by their names.
        self._spare: List[str] = []
        #: The newest commit record a look of this object has read: its number and
        #: the index it is for (`_unlisted`).
        self._record_read: Optional[Tuple[int, Optional[str]]] = None
        #: The ids of the segments the last look found without a receipt of any kind
        #: (`Survey.unacked`).
        self._unacked: Any = frozenset()
        #: The ids the commit record of the last look says are removed.
        self._gone: Any = frozenset()
        #: The commit record last read, with what it was read as.
        self._record_kept: Optional[Tuple[Any, Commit]] = None
        #: While this object holds the lock of the index: the thread that holds it,
        #: the number of the commit record its rewrite started from, and the ids of
        #: the segments it wrote in the place of others and has not committed. For
        #: that thread those are part of the index already.
        self._holder: Optional[int] = None
        self._base: Optional[int] = None
        self._pending: set = set()
        self._owner = "%d-%s" % (os.getpid(), os.urandom(6).hex())
        #: The newest commit record the holder of the lock knows of: the one its first
        #: look went by, then the one it wrote last; its number and the index it is
        #: for. While that is the record its rewrite goes on from (`_base`), a look
        #: that goes by an older one is behind what this object has read or written
        #: itself (`_forgotten`).
        self._own: Optional[Tuple[int, Optional[str]]] = None
        #: The sizes of the segments in `_pending`, where their writer has them
        #: without asking for them (a bucket: `IndexBucket.write`).
        self._written: Dict[str, int] = {}

    # -- settings ----------------------------------------------------------------

    @property
    def meta_path(self) -> str:
        return os.path.join(self.path, META_FILE)

    def uid(self) -> Optional[str]:
        """The identity of this creation of the index, read from its settings now; None
        for an index made before indexes had one. A 404 `EngineError` when there is no
        index."""
        return uid_of(self.meta())

    def identity(self) -> Tuple[Optional[str], bool]:
        """What a writer of new events needs of the index, from one look at its
        settings: its identity (`uid`), and whether it goes by receipts
        (`by_receipt`)."""
        meta = self.meta()
        return uid_of(meta), by_receipt(meta)

    def exists(self) -> bool:
        return settings_stored(self.meta_path, self.name)

    def create(self) -> None:
        """Make the place the index is kept in, before its settings are written."""
        try:
            os.makedirs(self.path, exist_ok=True)
        except OSError as err:
            raise EngineError("chunk engine: cannot create %s: %s" % (self.path, err))

    def destroy(self, uid: Any = None) -> None:
        """Remove the index with everything in it. `uid`: the identity of the index
        that is meant, which a bucket goes by (`IndexBucket.destroy`); in a folder the
        lock is all it takes, because a file is removed when the call says so."""
        try:
            # The settings go first: from then on the index does not exist. They are
            # renamed to the mark of a deletion (`GONE_FILE`), in one step, so that a
            # deletion that is cut off is told from an index that lost its settings:
            # `create_index` makes the first anew and refuses the second (`stranded`).
            os.replace(self.meta_path, os.path.join(self.path, GONE_FILE))
        except FileNotFoundError:
            pass
        except OSError as err:
            raise EngineError("chunk engine: cannot delete the index %s: %s"
                              % (self.name, err))
        # The mark goes last, with the folder: while a segment is stored, it says why.
        try:
            names = os.listdir(self.path)
        except OSError:
            names = []
        for name in names:
            if name != GONE_FILE:
                try:
                    os.unlink(os.path.join(self.path, name))
                except OSError:
                    pass                 # a folder, or not to be removed: `rmtree`
        shutil.rmtree(self.path, ignore_errors=True)

    def stranded(self) -> List[str]:
        """With the lock held, where no settings are stored: the ids of the stored
        segments that a stored commit record names, or that a published receipt
        speaks for beside a record. They are the events of an index that lost its
        settings (a copy that came without `index.json`), which `create_index` must
        not start over. None when the mark of a deletion is there: what is stored is
        what that deletion did not get to."""
        if os.path.exists(os.path.join(self.path, GONE_FILE)):
            return []
        # The look that found no settings can have been answered wrongly (`asked`).
        # Settings that can be opened are there: this is the index, and the first
        # settings of this creation will not replace them (`write_meta`).
        try:
            with open(self.meta_path, "rb"):
                return []
        except FileNotFoundError:
            pass
        except OSError:
            return []
        segments, records, receipts = self._entries()
        stored = set(name[:-len(SUFFIX)] for name in segments)
        if not stored or not records:
            return []
        spoken = set(parts[0] for parts in receipts.values() if not parts[3])
        for _, name in records:
            try:
                with open(os.path.join(self.path, name), "rb") as handle:
                    spoken.update(Commit.read(handle.read()).segments)
            except (OSError, ValueError):
                continue
        return sorted(stored & spoken)

    def meta(self) -> Dict[str, Any]:
        try:
            found = json.loads(asked(self.meta_path, settings_text, "the settings of the "
                                     "index %s cannot be read" % (self.name,)))
        except FileNotFoundError:
            raise EngineError("index %r not found" % (engine_index_id(self.name),), status=404)
        except (OSError, ValueError) as err:
            raise EngineError("chunk engine: the settings of the index %s cannot be read: %s"
                              % (self.name, err))
        if not isinstance(found, dict):
            raise EngineError("chunk engine: the settings of the index %s are not an object"
                              % (self.name,))
        return found

    def write_meta(self, meta: Dict[str, Any], new: bool = False) -> bool:
        """Write the settings, with the lock held. In a folder the lock is all it
        takes to change them: a file is replaced when the call says so and not later.
        In a bucket a request can arrive late, and the write is one that is done only
        on the settings that were read (`IndexBucket.write_meta`).

        `new`: they are the first of an index that is being created. Those are linked
        into place, which a folder does only when no file has the name. False when
        one has: another creator wrote its settings first, they stay as they are, and
        nothing was written. The lock keeps two creators apart only where both see
        it, and the look that found no settings can have been answered wrongly
        (`asked`); the first settings once replaced whatever was there, and with them
        the identity of an index that held events."""
        temporary = "%s.%d.%s.tmp" % (self.meta_path, os.getpid(), os.urandom(4).hex())
        try:
            with open(temporary, "w", encoding="utf-8") as handle:
                json.dump(meta, handle, sort_keys=True)
                handle.flush()
                os.fsync(handle.fileno())
            if new:
                try:
                    os.link(temporary, self.meta_path)     # fails when there are settings
                except FileExistsError:
                    if not _linked(temporary, self.meta_path):
                        return False
                finally:
                    _drop(temporary)
                # The index is made: the mark of a deletion before it has done its work.
                _drop(os.path.join(self.path, GONE_FILE))
            else:
                os.replace(temporary, self.meta_path)
            sync_folder(self.path)
        except OSError as err:
            raise EngineError("chunk engine: cannot write the settings of the index %s: %s"
                              % (self.name, err))
        return True

    @contextlib.contextmanager
    def locked(self, wait: bool = True) -> Iterator[bool]:
        """Hold the index's lock. With `wait=False` the block runs with False when
        another process holds it, and must then do nothing."""
        if fcntl is None:  # pragma: no cover
            with self._holding():
                yield True
            return
        timing = measurements.LockTiming("folder")
        handle = self._lock_file(wait)
        timing.acquired(handle is not None)
        if handle is None:
            yield False
            return
        try:
            with self._holding():
                yield True
        finally:
            try:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            finally:
                handle.close()
                timing.released()

    @contextlib.contextmanager
    def _holding(self) -> Iterator[None]:
        """Inside the lock. What the holder wrote in the place of other segments and
        did not commit (it failed, or found the index rewritten by someone else) is
        removed on the way out: it is part of nothing."""
        self._holder, self._base, self._pending = threading.get_ident(), None, set()
        try:
            yield
        finally:
            left = sorted(self._pending)
            self._holder, self._base, self._pending = None, None, set()
            if left:
                self.discard(left)

    def _mine(self) -> bool:
        """Whether this thread is the one that rewrites the index through this object:
        it holds the lock, or nobody does (a caller that brought no lock)."""
        return self._holder is None or self._holder == threading.get_ident()

    def _lock_file(self, wait: bool) -> Any:
        """The lock file of the index, open and locked; None when `wait` is false and
        another process holds it. A lock is of the file that was opened. When the index
        was deleted while this waited, and perhaps made again, that file is gone: its
        lock keeps nobody out, and whoever opens the lock file of the new index gets a
        lock too. So the file is looked at again once it is locked, and when it is no
        longer the one at that place, the one that is there now is taken instead. An
        index that is gone has none, and that is the error."""
        path = os.path.join(self.path, LOCK_FILE)
        while True:
            try:
                # Opening it makes it, so "no such file" says that the folder is not
                # there. That is asked as the settings are (`asked`): as many times,
                # and it is the answer only when the folder of the engine does not
                # list the folder of the index either.
                handle = asked(path, lambda name: open(name, "a+"), "cannot lock the "
                               "index %s" % (self.name,), lambda name: _in_listing(self.path))
            except FileNotFoundError:
                # No folder: the index was deleted, perhaps while this waited. That
                # is taken from the settings and from nothing else: when they are
                # there, it was the folder that was answered "not there".
                if self.exists():
                    raise EngineError("chunk engine: cannot lock the index %s: its folder "
                                      "was said not to be there, and its settings are. "
                                      "Nothing was changed. Run the call again."
                                      % (self.name,), status=503)
                raise EngineError("index %r not found" % (self.name,), status=404)
            except OSError as err:
                raise EngineError("chunk engine: cannot lock the index %s: %s"
                                  % (self.name, err))
            try:
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
            except OSError:
                handle.close()
                if wait:
                    raise EngineError("chunk engine: cannot lock the index %s" % (self.name,))
                return None
            try:
                same = os.path.samestat(os.fstat(handle.fileno()), os.stat(path))
            except OSError:
                same = False
            if same:
                return handle
            handle.close()     # which gives the lock of the old file back

    # -- segments ----------------------------------------------------------------

    def _entries(self) -> Tuple[List[str], List[Tuple[int, str]],
                                Dict[str, Tuple[str, int, str, int]]]:
        """One listing of the folder: the names of the segment files, in order; the
        commit records as `(number, name)`, in order; and the receipts by their names,
        each as `(segment id, size, identity, receipt length)`.

        The names are read at once and the length of each receipt after that. A
        receipt that is gone by then was removed by a commit, which writes its record
        before it removes the receipts the record speaks for (`commit`): the names
        are older than that record. Read by them, the segment would have no receipt
        and no record that names it, like one whose receipt was lost
        (`Survey.unacked`), and a search would leave it out and call its answer
        partial. So the folder is listed again, `LISTING_TRIES` times at most; after
        that the receipt is left out, as one that was never written."""
        for left in range(LISTING_TRIES - 1, -1, -1):
            names = self._names()
            records: List[Tuple[int, str]] = []
            receipts: Dict[str, Tuple[str, int, str, int]] = {}
            stale = False
            shown = set(names)
            for name in names:
                number = number_of(name)
                if number is not None:
                    records.append((number, name))
                    continue
                read = receipt_parts(name)
                if read is not None:
                    try:
                        length = self._receipt_length(name)
                    except FileNotFoundError:
                        if left:
                            stale = True     # a commit took it over: list again
                            break
                        continue
                    except OSError as err:
                        raise EngineError("chunk engine: cannot inspect receipt %s: %s"
                                          % (name, err))
                    receipts[name] = read + (length,)
            if not stale:
                break
        # A name the folder lists twice (it may, when the folder changes while it is
        # read) is one file: a segment read twice had its events in an answer twice.
        return (sorted(name for name in shown if name.endswith(SUFFIX)), sorted(set(records)),
                receipts)

    def _names(self) -> List[str]:
        """The names in the folder of the index.

        A folder that is not there means that there is no such index, and "no such
        file" is the answer of one moment (`asked`): the folder is asked
        `SETTINGS_LOOKS` times, and is there when the folder of the engine lists it.

        A shared folder can also say so of a folder that was removed and made again
        under its name: the shared folders of Docker Desktop did, for an index that
        had been deleted and created again, while the settings inside it could be
        read by their name. A search of the new index failed with "not found". The
        settings cannot be there without the folder. So when the folder is said not
        to be there, and its settings answer or a listing shows it, the folder is
        listed again, after the pauses of `_receipt_looks` and for as long. After
        that the call fails, and does not say "not found". An index that is not
        there has no settings either, and is told so without a pause. Another error
        of the listing is not waited for longer than `asked` does."""
        said: List[OSError] = []

        def listed(path: str) -> List[str]:
            try:
                return os.listdir(path)
            except OSError as err:
                said[:] = [err]
                raise

        looks: Optional[Iterator[bool]] = None
        while True:
            failed: Optional[EngineError] = None
            try:
                return asked(self.path, listed, "cannot list the index %s" % (self.name,))
            except FileNotFoundError:
                # Said every time, and the folder of the engine does not list it.
                if not self.exists():
                    raise EngineError("index %r not found" % (engine_index_id(self.name),),
                                      status=404)
            except EngineError as err:
                # Not settled: an error, or "no such file" for a folder that is listed.
                if not said or not isinstance(said[0], FileNotFoundError):
                    raise
                failed = err
            if looks is None:
                looks = self._receipt_looks()
            if not next(looks, False):
                raise failed or EngineError(
                    "chunk engine: cannot list the index %s: its folder is said not to be "
                    "there, and its settings are in it" % (self.name,))

    def _receipt_length(self, name: str) -> int:
        """How long the receipt of this name is, which is what says its state
        (`receipt.py`): empty, it is published; as long as `PENDING`, reserved; else
        void.

        The reservation is the one state that changes, and a shared folder may go on
        giving the size a file had before its last write (it keeps what `stat`
        answered). Taken at its word, a receipt that was published a moment ago read
        as a reservation: its segment was left out of the look as one that is still
        being written, and a search answered without acknowledged events and called
        its answer exact. So a size that says "reserved" is asked again of the file
        itself, which is opened and read.

        What it holds decides, and not its length: a cancellation that was cut
        between its two writes is as long as a reservation (`receipt.cancelled`).
        It is given the length of a void receipt here, which is what it is for
        everyone who reads the look."""
        path = os.path.join(self.path, name)
        length = os.path.getsize(path)
        if length == len(PENDING):
            with open(path, "rb") as handle:
                held = handle.read(len(PENDING) + 1)
            length = len(VOID) if cancelled(held) else len(held)
        return length

    def _receipt_at(self, name: str) -> Optional[int]:
        """The length of the receipt of this name (`_receipt_length`), asked for by
        its name and not of a listing; None when there is none."""
        try:
            return self._receipt_length(name)
        except FileNotFoundError:
            return None
        except OSError as err:
            raise EngineError("chunk engine: cannot inspect receipt %s: %s" % (name, err))

    def _has(self, name: str) -> bool:
        """Whether a file of this name is stored in the index, asked for by its name
        and not of a listing."""
        return os.path.exists(os.path.join(self.path, name))

    def _there(self, segment: Segment) -> bool:
        """Whether a segment that a look opened is still stored, asked for where it
        was opened and not of a listing."""
        return os.path.exists(segment.path)

    def _listed(self) -> List[str]:
        return self._entries()[0]

    def segments(self) -> List[Segment]:
        """Every segment of the index, replaced ones included, oldest first. Not among
        them: a segment file that was written for another index of this name
        (`strangers`), one that replaces others and that no commit record names, and
        one of new events without a receipt in an index that goes by them
        (`Survey.loose`)."""
        return self.survey().found

    def strangers(self) -> List[Segment]:
        """The segment files in the folder that were written for another index of this
        name: one that was deleted, of which they are what could not be removed or what
        a writer that outlived it wrote. They are in nobody's way; `sweep` removes
        them."""
        return list(self.survey().strange)

    def survey(self, go_on: bool = False) -> Survey:
        """Look at the index: its segments, sorted by what the newest commit record
        and the receipts say of them (`Survey`).

        A segment the record or a receipt names and that is not stored, or not with
        the size it says, means the index is damaged, and this raises: answering with
        the rest would be an answer that lacks events and does not say so. So does an
        index that goes by records and has none. With `go_on` (`repair`) the look
        comes back and says what is lost.

        Without settings there is no index, and this raises the 404 of `meta`. It
        once answered with an empty look instead, and whoever asked took the index
        for an empty one: a commit wrote a record for no index that named nothing, a
        deletion found nothing to remove."""
        meta = self.meta()
        uid, strict, gated = uid_of(meta), by_record(meta), by_receipt(meta)
        suspect: Any = None
        behind: Optional[List[str]] = None
        patience: Optional[Iterator[bool]] = None
        left = LOOKS
        while left:
            left -= 1
            try:
                every, sizes, records, receipts = self._stored()
                record, unread = self._record_of(records, uid, go_on)
            except Vanished:
                continue          # rewritten since it was listed: look again
            found = self._sorted(every, sizes, record, unread, records, uid, strict,
                                 receipts, gated)
            self._read(found)
            if found.lost or found.resized or found.unread:
                # Once more before the index is called damaged: the listing may be
                # from before the record, or the segment from before a newer record
                # took it away. `repair` looks twice as well, and asks the files as
                # a search does: a writer of new events takes no lock, and a receipt
                # that was made final while the folder was listed is of a segment
                # that is in its place by now. Going on without it would give up
                # events their writer was told are stored.
                mark = (found.record.number if found.record else 0, found.lost, found.resized)
                believed = False
                if suspect == mark:
                    unlisted = self._unlisted(found)
                    if go_on:
                        # A record that is listed and cannot be read was not left out.
                        listed = set(name for _, name in found.records)
                        unlisted = [name for name in unlisted if name not in listed] \
                            + self._unlisted_proofs(found)
                    elif not unlisted:
                        raise self._damaged(found)
                    # Twice the same, and the files say otherwise: the folder lists
                    # its names late. That is looked at again for as long as a writer
                    # looks for its reservation, and is not one of the LOOKS. So is,
                    # for `repair`, a folder that lists no commit record to a process
                    # that knows none to ask for by its name (`_record_unknown`).
                    if unlisted or self._record_unknown(found):
                        if patience is None:
                            patience = self._receipt_looks()
                        if next(patience, False):
                            left += 1
                        elif unlisted:
                            raise self._listed_late(unlisted)
                        else:
                            believed = True
                    else:
                        believed = True       # `repair` goes on with what is lost
                if not believed:
                    suspect = mark
                    self._look_again()
                    continue
            newer: Optional[List[str]] = None
            if found.unacked:
                gaps = self._gaps(found)
                if gaps is not None:
                    found.unacked = gaps
                newer = self._newer(found, gaps is None)
            elif found.record is not None:
                # No look goes by a commit record that is not the newest, whatever
                # it shows: the record after it is asked for by its name (`_newer`).
                newer = self._newer(found)
            if newer is not None:
                # Read across a commit: the folder never was as this look has it.
                # Or the folder does not list its newest record: the look that
                # follows goes by the same one, and then the folder is listed again
                # for as long as a writer looks for its reservation, which is not
                # one of the LOOKS.
                if newer and newer == behind:
                    if patience is None:
                        patience = self._receipt_looks()
                    if not next(patience, False):
                        raise self._listed_late(newer)
                    left += 1
                behind = newer
                if left or not found.unacked:
                    self._look_again()
                    continue
                # Its segment without a receipt may be a published one.
                found.doubted = True
            return self._looked(found)
        raise EngineError("chunk engine: the segments of the index %s keep changing"
                          % (self.name,))

    def _read(self, found: Survey) -> None:
        """Keep which commit record a look read (`_record_read`): the one with the
        highest number this object has read for the index. A look that is shown a
        lower one does not take its place here; `_newer` decides."""
        record, read = found.record, self._record_read
        if record is not None and (read is None or read[1] != record.index
                                   or read[0] <= record.number):
            self._record_read = (record.number, record.index)

    def _newer(self, found: Survey, crossed: Optional[bool] = None) -> Optional[List[str]]:
        """None when the commit record a look went by is the newest of the index.
        Else the names of the newer records that are stored when they are asked for
        by their names, which is none when the record of the look is itself gone.
        `crossed`: what `_crossed` said of this look, where it was asked already.

        A look goes by the newest record its listing shows. A commit writes its
        record and then removes the one before it, and that removal can fail, or
        its writer can be stopped before it: two records are stored then, until the
        next commit or sweep. A listing that left the newer one out gave a look by
        the older one, and nothing in that look was odd: the segment of a merge is
        by the older record a rewrite nobody committed, what it replaced is gone
        with its receipts, nothing is lost and nothing is without a receipt. A
        search answered with no event of an index that held them all and called
        that exact, and `verify` counted none and reported nothing. So every look
        asks (`_crossed`), not only one that misses something.

        And no look goes back below a record this object has read: when it is
        shown a lower number for the same index, the record it read and the
        `RECORDS_AHEAD` after it are asked for by their names. One that is stored
        was left out of the listing. When none is, the records this object read are
        gone and none took their place: the index was put back from a copy, or
        repaired after it lost its record. The look is taken at its word then, and
        the record it went by is the one this object has read from here on."""
        record = found.record
        if record is None:
            return None
        if self._crossed(found) if crossed is None else crossed:
            after = name_of(record.number + 1, record.index)
            return [after] if self._has(after) else []
        read = self._record_read
        if read is not None and read[1] == record.index and read[0] > record.number:
            for ahead in range(RECORDS_AHEAD + 1):
                name = name_of(read[0] + ahead, read[1])
                if self._has(name):
                    return [name]
            self._record_read = (record.number, record.index)
        return None

    def _gaps(self, found: Survey) -> Optional[List[Segment]]:
        """Of the segments of new events a look found without a receipt
        (`Survey.unacked`), those that have none; None when the look cannot say.

        A look reads the names of the folder, then the receipts and the record, and
        the names of a large folder are not read at one moment either. A look across
        a write can have a segment and not the receipt that was reserved for it. A
        look across a commit can have a segment, not the record that names it, and
        not the receipt, which the commit removed once its record was written: a
        segment that is published looks like one that lost its receipt, a search
        leaves its events out, and nothing that is stored afterwards tells the two
        apart.

        So the files are asked. A segment that has a receipt now, which neither the
        listing nor the first question for it by its name (`_asked`) found, makes the
        look be taken again: the next one reads the receipt and goes by what it
        says. Such a segment was once taken for one that was being written while
        the folder was listed, and left out of the look without a word. A receipt
        is reserved before its segment is in place, so that is not what it was: a
        shared folder had answered "no such file" for a receipt that was there, a
        search answered without events it had acknowledged and called that exact,
        and a sweep removed the segment and its receipt for good. For the
        others: the record after the one the look went by is not stored, and that one
        still is, so it is the newest, because the records that are stored have no
        gap (`_drop_records`). Then no record spoke for these segments up to that
        question, and no commit had removed their receipts before the first: they
        had none. Else a commit came in between (`_crossed`) and the look is taken
        again, also when every segment has a receipt now: one of them may be a
        receipt the listing left out (`_asked`). A segment that is no longer stored
        is no gap either: it was removed, and a record that named it once need not
        name it now."""
        record = found.record
        if record is None:
            return found.unacked
        gaps = []
        late = False
        for segment in found.unacked:
            try:
                name = receipt_name(segment.id, segment.size, segment.index_uid)
            except ValueError:
                gaps.append(segment)      # an id no receipt can be named for
                continue
            if not self._has(name):
                gaps.append(segment)
            else:
                late = True
        if late or self._crossed(found):
            return None
        return [segment for segment in gaps if self._there(segment)]

    def _crossed(self, found: Survey) -> bool:
        """Whether a commit was made since a look read its commit record: the record
        after the one it went by is stored, or that one is not stored any more. The
        files are asked for by their names. Else the record of the look is still the
        newest, because the records that are stored have no gap (`_drop_records`)."""
        record = found.record
        if record is None:
            return False
        if self._has(name_of(record.number + 1, record.index)):
            return True
        own = ("", tag_of(found.uid))
        return not any(self._has(name) for number, name in found.records
                       if number == record.number and (parts_of(name) or (0, None))[1] in own)

    def _stored(self) -> Tuple[List[Segment], Dict[str, int], List[Tuple[int, str]],
                               Dict[str, Tuple[str, int, str, int]]]:
        """Every segment file in the folder, opened, oldest first, whatever it was
        written for; the size of each by its id; the commit records; and the
        receipts (`_entries`)."""
        found, records, receipts = self._every()
        return (found, dict((segment.id, segment.size) for segment in found), records,
                receipts)

    def _look_again(self) -> None:
        """Before the next look of `survey`: forget what was kept of the last one."""
        self._record_kept = None

    def _looked(self, found: Survey) -> Survey:
        self._strange, self._loose, self._gone = found.strange, found.loose, found.removed
        self._spare = found.spare + found.stray
        self._unacked = frozenset(segment.id for segment in found.unacked)
        if self._base is None and self._holder == threading.get_ident():
            # The first look of the one that holds the lock: what it rewrites is the
            # index as this record has it, and its own record is the next one.
            self._base = found.newest
            if found.record is not None:
                self._own = (found.record.number, found.record.index)
        return found

    def _sorted(self, every: Sequence[Segment], sizes: Dict[str, int],
                record: Optional[Commit], unread: bool, records: Sequence[Tuple[int, str]],
                uid: Optional[str], strict: bool,
                receipts: Optional[Dict[str, Tuple[str, int, str, int]]] = None,
                gated: bool = False) -> Survey:
        """`_judge`, for an index that may have lost its record. One that goes by
        records (`strict`) and has none, or none that can be read, has nothing that
        tells which segments are part of it: the look says so (`Survey.unread`), and
        its segments are sorted by what they say of each other, which is what `repair`
        goes on with when it is told to."""
        if strict and record is None:
            unread = True
        found = self._judge(every, sizes, record, records, uid, strict and not unread,
                            receipts, gated)
        fuller = self._asked(found, receipts) if found.unacked else None
        if fuller is not None:
            # A receipt the listing did not show counts like one it showed.
            found = self._judge(every, sizes, record, records, uid, strict and not unread,
                                fuller, gated)
        found.unread = unread
        return found

    def _asked(self, found: Survey,
               receipts: Optional[Dict[str, Tuple[str, int, str, int]]]
               ) -> Optional[Dict[str, Tuple[str, int, str, int]]]:
        """The receipts of a listing together with those it did not show: of the
        segments a look has without a receipt (`Survey.unacked`), the receipts that
        are there when they are asked for by their names. None when there is none.

        A listing is not the truth about a receipt. A folder that is shared into a
        virtual machine or mounted over a network can leave a name out, and a store
        can list an object late. A segment whose receipt was left out looked like one
        that has none, and what followed went by that: a search answered without its
        events, which were acknowledged, and called the answer exact; a merge that
        had read the segment took it out and left its receipt standing; and a sweep
        removed the segment, once it was an hour old, as one nobody had published.
        So before a segment is taken to have no receipt, the receipt is asked for by
        the name it has, and what it says counts as if the listing had shown it:
        published, reserved or void.

        A published one makes its segment part of the look, so it counts only while
        the commit record the look went by is still the newest (`_crossed`): after a
        commit, the segments of that record and this one never were the index
        together. The segment then stays without a receipt, and the look is taken
        again where it can be (`_gaps`)."""
        added: Dict[str, Tuple[str, int, str, int]] = {}
        for segment in found.unacked:
            try:
                name = receipt_name(segment.id, segment.size, segment.index_uid)
            except ValueError:
                continue                  # an id no receipt can be named for
            length = self._receipt_at(name)
            if length is not None:
                added[name] = (segment.id, segment.size, tag_of(segment.index_uid), length)
        if not added:
            return None
        if not all(parts[3] for parts in added.values()) and self._crossed(found):
            return None
        whole = dict(receipts or {})
        whole.update(added)
        return whole

    def _judge(self, every: Sequence[Segment], sizes: Dict[str, int],
               record: Optional[Commit], records: Sequence[Tuple[int, str]],
               uid: Optional[str], strict: bool = False,
               receipts: Optional[Dict[str, Tuple[str, int, str, int]]] = None,
               gated: bool = False) -> Survey:
        """Sort the segments that are stored by what the record and the receipts say.
        `sizes` is every segment that is stored, by its id, whether or not it was
        opened. `strict`: the index has gone by records since it was created
        (`by_record`), so that without a record no segment that replaces others is
        part of it. `gated`: it goes by receipts (`by_receipt`), so that a segment of
        new events is part of it only when a receipt or the record names it. Without
        a record that cannot be told: a segment the record named has no receipt any
        more, so every segment of new events is taken (`Survey.assumed`), which is
        what `repair` goes on with when it is told to go on without the record. Not
        taken is one whose receipt is a reservation, or the proof of a cancellation
        (`_void_proves`): its writer was not told that the events are stored."""
        strange = [segment for segment in every if segment.index_uid != uid]
        mine = [segment for segment in every if segment.index_uid == uid]
        named: Dict[str, int] = record.segments if record is not None else {}
        removed: Any = record.removed if record is not None else frozenset()
        # What a merge took in is out of the index like what the record says is
        # removed, whatever is stored again beside it (`_merged`).
        removed = removed | self._merged(mine, record, removed)
        own = tag_of(uid)
        acks: Dict[str, int] = {}
        names: Dict[str, str] = {}
        spare: List[str] = []
        stray: List[str] = []
        voids: List[str] = []
        voided = set()
        publishing: Dict[str, str] = {}
        for name, (segment_id, size, tag, length) in sorted((receipts or {}).items()):
            if not gated or tag != own:
                stray.append(name)
            elif length:
                if length == len(PENDING):
                    publishing[segment_id] = name
                else:
                    voids.append(name)
                voided.add(segment_id)
            elif segment_id in named or segment_id in removed:
                spare.append(name)       # the record speaks for the segment
            else:
                acks[segment_id] = size
                names[segment_id] = name
        pending = self._pending if self._mine() else ()
        loose: List[Segment] = []
        if record is not None or strict:
            loose = [segment for segment in mine
                     if segment.replaces and segment.id not in named
                     and segment.id not in removed and segment.id not in pending]
        unacked: List[Segment] = []
        assumed: List[Segment] = []
        if gated:
            bare = [segment for segment in mine
                    if not segment.replaces and segment.id not in named
                    and segment.id not in removed and segment.id not in acks]
            if record is None:
                # Nothing says which of them the lost record named. A reservation and
                # the proof of a cancellation still say which it did not.
                assumed = [segment for segment in bare
                           if segment.id not in voided or not self._void_proves(
                               segment.id in publishing)]
                held = set(segment.id for segment in assumed)
                bare = [segment for segment in bare if segment.id not in held]
            loose += bare
            unacked = [segment for segment in bare if segment.id not in voided]
        if loose:
            apart = set(segment.id for segment in loose)
            mine = [segment for segment in mine if segment.id not in apart]
        found = Survey(mine, strange, loose, removed, record, records, uid)
        found.acks, found.receipts = acks, names
        found.spare, found.stray, found.voids = spare, stray, voids
        found.unacked = unacked
        found.assumed = assumed
        found.publishing = publishing
        found.lost = sorted([key for key in named if key not in sizes]
                            + [key for key in acks if key not in sizes])
        found.resized = sorted(
            [key for key, size in named.items() if key in sizes and sizes[key] != size]
            + [key for key, size in acks.items() if key in sizes and sizes[key] != size])
        return found

    @staticmethod
    def _merged(mine: Sequence[Segment], record: Optional[Commit], removed: Any) -> Any:
        """The ids of the segments of new events that are stored although their events
        are in a segment that took their place: one that names them in `replaces`,
        or one that holds events first written in them (`Segment.origin_numbers`).
        With a record, only a segment the record names is asked: an abandoned
        rewrite proves nothing.

        The index itself never keeps such a segment for long: it goes with the record
        that takes it out, and its receipt before it. A copy that keeps what the index
        removed does (a folder copied in two passes, a replica that does not carry
        deletions, an old object put back), and two commits later the newest record
        no longer says that the segment is removed. Its receipt then looked like one
        that stands, and the segment was read beside the merged one, every event of
        it twice; without a receipt it looked like a segment `repair` can take in.
        A segment whose events are all gone from the index (deleted, or expired) has
        no such witness, and nothing else that is stored is one."""
        named = record.segments if record is not None else None
        fresh = [segment.id for segment in mine if not segment.replaces
                 and segment.id not in (named or ()) and segment.id not in removed]
        if not fresh:
            return frozenset()
        rewrites = [segment for segment in mine if segment.replaces
                    and (named is None or named.get(segment.id) == segment.size)]
        replaced = set(name for segment in rewrites for name in segment.replaces)
        merged = set()
        for key in fresh:
            try:
                number = int(key.replace("-", ""), 16)    # as `identify_chunks` has it
            except ValueError:
                number = -1
            if key in replaced or any(number in segment.origin_numbers()
                                      for segment in rewrites):
                merged.add(key)
        return frozenset(merged)

    @staticmethod
    def _twice(live: Sequence[Segment]) -> List[Tuple[Segment, Segment]]:
        """Pairs of the segments a look reads that hold events first written in one
        and the same segment (`Segment.origin_numbers`), the older one in front.

        A merge and a deletion write all the events of a segment into one other
        segment. So the segments an index is read by never share a segment of
        origin, and two that do hold the same events: one of them is from before a
        rewrite the other has in it, and is stored again (a copy that keeps what the
        index removed). `_merged` and the commit record tell most of them apart.
        They cannot where the record is lost and the old one was itself written in
        the place of others, two rewrites back, so that nothing stored names it in
        `replaces`; nor where a record was written of both. `repair` without the
        record took both: a search returned 22 events for 15 and called the count
        exact, and a deep verification passed."""
        seen: set = set()
        pairs: List[Tuple[Segment, Segment]] = []
        for place, segment in enumerate(live):
            numbers = segment.origin_numbers()
            if not seen.isdisjoint(numbers):
                pairs.append((next(other for other in live[:place]
                                   if not numbers.isdisjoint(other.origin_numbers())),
                              segment))
            seen.update(numbers)
        return pairs

    @staticmethod
    def _time_of(segment: Segment) -> float:
        """When a segment was written, in seconds, as its id has it
        (`new_segment_id`): one a deletion wrote keeps the `created` of the segment
        it took the place of."""
        try:
            return int(segment.id[:13], 16) / 1000.0
        except ValueError:
            return segment.created

    def written_before(self, segment: Segment, moment: float) -> Any:
        """Which events of a segment were first written more than `UNACKED_AFTER`
        before a moment (in seconds): a writer of new events does not take that long
        from its segment to its receipt. None when none were; True when all were;
        else the numbers of the chunks they were first written in, as a set.

        A chunk says in which segment its events were first written
        (`identify_chunks`), through every merge and deletion since, and the id of
        that segment says when. A chunk from before chunks said so counts by the id
        of the segment it is in now."""
        own = self._time_of(segment)

        def written(number: Any) -> float:
            origin = original_segment_id(number)
            try:
                return int(origin[:13], 16) / 1000.0 if origin else own
            except ValueError:
                return own

        def numbers() -> Iterator[Any]:
            for chunk in segment.chunks:
                if chunk.rows:
                    for number in chunk.origins if chunk.origins is not None else (chunk.uid,):
                        yield number

        span = getattr(segment, "_written_span", None)
        if span is None:
            times = [written(number) for number in numbers()] or [own]
            span = segment._written_span = (min(times), max(times))
        limit = moment - UNACKED_AFTER
        if span[0] >= limit:
            return None
        if span[1] < limit:
            return True
        return set(number for number in numbers() if written(number) < limit)

    def _ahead(self, found: Survey) -> List[Segment]:
        """The segments that say the commit record a look went by is not the last one
        the index had. Such a segment was written in the place of others, no record
        that is stored names it (`Survey.loose`), and:

        - a segment it replaced is not stored, and the record does not say that it
          was removed; and
        - it was written from a segment the record or a receipt names that is not
          stored; or it holds events of a segment that the index does not hold by
          this record and that is neither stored nor removed by the record, and it
          was written after the record, or that segment is one the record or a
          receipt names.

        What a rewrite replaced is removed only after a commit record names the
        rewrite. So a rewrite whose sources are gone was named by a record; or
        another rewrite took its sources in, and then the index holds their events;
        or it is an old one that a copy stored again, with events that were deleted
        since, and then it is older than the record. What is left is a record that
        is behind: a copy with an older record and not the newest one. Read by that
        record, an index of 15 events was 7; `verify` passed it; `repair` gave up
        the segment the record named, where that was not stored, and left an index
        of no events; and a sweep removed the newer segment an hour later, as one
        nobody had committed.

        The time a record was written is compared with the time in the id of a
        segment, and two machines may have set them by two clocks. It decides only
        whether `repair` and `verify` stop and a sweep leaves the segment, never
        what is removed."""
        record = found.record
        rewrites = [segment for segment in found.loose if segment.replaces]
        if record is None or not rewrites:
            return []
        known = set(segment.id for segment in found.found) \
            | set(segment.id for segment in found.loose) | set(found.removed)
        lost = set(found.lost)
        held: Optional[set] = None
        ahead = []
        for segment in rewrites:
            if all(name in known for name in segment.replaces):
                continue
            if lost.isdisjoint(segment.replaces):
                if held is None:
                    held = set()
                    for live in found.live():
                        held.update(live.origin_numbers())
                more = set(original_segment_id(number | 1 << 112)
                           for number in segment.origin_numbers() if number not in held)
                more.difference_update(known)
                if not more or (lost.isdisjoint(more)
                                and not 0 < record.written < self._time_of(segment)):
                    continue
            ahead.append(segment)
        return ahead

    def undecided(self, found: Survey) -> List[str]:
        """What a look found stored in a way that can be read as two different
        indexes (`_twice`, `_ahead`): a sentence for each, with what there is to
        choose. None when the index can be read in one way only. While there is
        one, `repair` changes nothing and `verify` does not pass the index: which
        reading is the index, nothing that is stored says, and going on by the
        wrong one stores events twice or gives up events that are stored.

        A look that has a segment which says its record is behind, and that was not
        read by the newest record that is stored (`_behind`), says nothing of what
        is stored: its one sentence says that, and to run the command again."""
        said = []
        for first, second in self._twice(found.live()):
            said.append(
                "The segments %s and %s hold events that were first written in one and "
                "the same segment: one of them is from before a merge or a deletion "
                "that the other has in it, and a search of both returns those events "
                "twice. %s Move the one that is not part of the index out of where the "
                "index is stored, and run the command again. The one that was written "
                "last is the index as it was last rewritten, unless that rewrite was "
                "never completed." % (
                    self._shown(first), self._shown(second),
                    "The commit record is lost, and the segments do not say which of the "
                    "two is part of the index." if found.record is None else
                    "By the commit record and the receipts both are part of the index."))
        ahead = self._ahead(found)
        if ahead and self._behind(found):
            ahead = []
            said.append(
                "The index was not read by its newest commit record: a newer one is "
                "stored, and the listing of the index did not show it or it was written "
                "meanwhile. Run the command again. A folder that is shared into a "
                "virtual machine or mounted over a network can list its files late.")
        if ahead:
            own = ("", tag_of(found.uid))
            records = ", ".join(name for _, name in found.records
                                if (parts_of(name) or (0, None))[1] in own)
        for segment in ahead:
            said.append(
                "The segment %s was written in the place of others that are no longer "
                "stored, and no commit record that is stored (%s) names it. A segment is "
                "removed only after a commit record names the one that took its place: "
                "a newer record named this segment and is not stored, or what it "
                "replaced was lost. By the record that is stored, the index is without "
                "events this segment holds, and may hold events that were deleted "
                "since. Put the newest commit record back from a copy. Or go on by what "
                "the segments say: move the commit records out of where the index is "
                "stored, and run trailgrep engine repair --index %s --without-record. "
                "Or keep the index as the record has it: move this segment out, and "
                "run the command again." % (self._shown(segment), records, self.name))
        return said

    def _shown(self, segment: Segment) -> str:
        """A segment as a message names it: its id, its events and when it was
        written."""
        try:
            when = time.strftime(", written %Y-%m-%d %H:%M:%SZ",
                                 time.gmtime(self._time_of(segment)))
        except (OverflowError, OSError, ValueError):
            when = ""
        return "%s (%d events%s)" % (segment.id, segment.rows, when)

    def _behind(self, found: Survey) -> bool:
        """Whether a look that has a segment which says its record is behind
        (`_ahead`) was not read by the newest record that is stored: it was read
        across a commit, or from a listing that left the newest record out. The
        records are asked for by their names (`_crossed`)."""
        return bool(self._ahead(found)) and (found.doubted or self._crossed(found))

    def _undecided(self, said: Sequence[str]) -> EngineError:
        """Why `repair` does not go on where `undecided` found something."""
        return EngineError(
            "chunk engine: what is stored of the index %s can be read in more than one "
            "way, so it was not repaired. Nothing was changed. %s%s" % (
                self.name, " ".join(said[:UNLISTED_NAMED]),
                " And %d more of the kind." % (len(said) - UNLISTED_NAMED)
                if len(said) > UNLISTED_NAMED else ""), status=409)

    def _void_proves(self, pending: bool = False) -> bool:
        """Whether a receipt that is not empty proves by itself, without a commit
        record, that its segment is no part of the index. A reservation (`pending`)
        does: it is made final before any record can name the segment. A void one
        does where only one of "publish" and "cancel" can take the place of a
        reservation, under the lock on the inode of the receipt. Without that lock a
        void receipt may have been made beside a receipt that a commit record has
        since retired (`acknowledged`)."""
        return pending or fcntl is not None

    def _unlisted(self, found: Survey) -> List[str]:
        """The files that say a look which calls segments lost went by a listing that
        left names out: the segments it calls lost that are stored when they are
        asked for by their names, and the commit record after the one it went by.

        A look goes by the names the folder lists. A folder that is shared into a
        virtual machine or mounted over a network can leave out names of files that
        are there while others are added and removed, and do so twice in a row: a
        segment that a receipt or the record names, or the newest record, by which
        the segments of the one before it were removed, or the only record there is.
        The index is not damaged."""
        if found.unread and found.record is None and self._record_read is not None:
            # No record is listed, and this process has read one: that one, or one
            # of those that took its place since, is asked for by its name.
            number, index = self._record_read
            for ahead in range(RECORDS_AHEAD + 1):
                name = name_of(number + ahead, index)
                if self._has(name):
                    return [name]
        if not found.lost:
            return []
        names = [key + SUFFIX for key in found.lost if self._has(key + SUFFIX)]
        if found.record is not None:
            after = name_of(found.record.number + 1, found.record.index)
            if self._has(after):
                names.append(after)
        return names

    def _unlisted_proofs(self, found: Survey) -> List[str]:
        """For `repair`, which goes on where a search stops: the receipts a look did
        not list that are stored when they are asked for by their names and say that
        their segment is no part of the index, of the segments the look would take
        without a receipt (`Survey.assumed`). A reservation or the proof of a
        cancellation that a listing left out must not make `repair` take the
        segment in."""
        names = []
        listed = set(found.voids) | set(found.publishing.values())
        for segment in found.assumed:
            try:
                name = receipt_name(segment.id, segment.size, segment.index_uid)
                if name not in listed and self._receipt_at(name):
                    names.append(name)
            except (OSError, ValueError):
                pass              # no such receipt, or an id none can be named for
        return names

    def _record_unknown(self, found: Survey) -> bool:
        """Whether a look that shows no commit record of the index has no record to
        ask for by its name either (`_unlisted` asks for the one this process read
        last): this process has read none. All it can do before it believes the
        listing is to list again."""
        if not found.unread or found.record is not None or self._record_read is not None:
            return False
        own = ("", tag_of(found.uid))
        return not any((parts_of(name) or (0, None))[1] in own for _, name in found.records)

    def _listed_late(self, unlisted: Sequence[str]) -> EngineError:
        return EngineError(
            "chunk engine: the folder of the index %s does not list %d of the files that "
            "are stored in it (%s), %s seconds after they were first looked for. A "
            "search would answer without events, so it is not run. A folder that is "
            "shared into a virtual machine or mounted over a network can list its "
            "files late: keep the index on a disk of the machine, or allow more time "
            "with %s" % (self.name, len(unlisted), ", ".join(unlisted[:UNLISTED_NAMED])
                         + (" and %d more" % (len(unlisted) - UNLISTED_NAMED)
                            if len(unlisted) > UNLISTED_NAMED else ""),
                         RECEIPT_WAIT_SECONDS, RECEIPT_WAIT_VARIABLE))

    def _damaged(self, found: Survey) -> EngineError:
        if found.unread:
            return EngineError(
                "chunk engine: the index %s is damaged: its commit record is not stored. "
                "Without it nothing says which segments are part of the index, so a "
                "search is not run. Put the record back from a copy. To go on without "
                "it, see: trailgrep engine repair --index %s" % (self.name, self.name))
        if found.lost:
            what = ("%d of its segments are in its commit record or have a receipt and "
                    "are not stored (%s)" % (
                        len(found.lost), ", ".join(found.lost[:3])
                        + (" and %d more" % (len(found.lost) - 3)
                           if len(found.lost) > 3 else "")))
        else:
            what = ("%d of its segments are not of the size its commit record or their "
                    "receipt says (%s)" % (len(found.resized), ", ".join(found.resized[:3])))
        return EngineError(
            "chunk engine: the index %s is damaged: %s. A search would answer without "
            "their events, so it is not run. Put the segments back, or go on without "
            "them: trailgrep engine repair --index %s" % (self.name, what, self.name))

    def _record_of(self, records: Sequence[Tuple[int, str]], uid: Optional[str],
                   go_on: bool = False) -> Tuple[Optional[Commit], bool]:
        """The commit record the index is read by, given the records that are stored:
        the newest that is for this index. One for another index of the name (what a
        deleted index left) is passed over, whatever its number: by its name when
        that carries an identity, and else by what it says. `(record or None, whether
        one could not be read)`. `Vanished` when a record went between the listing
        and now."""
        own = tag_of(uid)
        for number, name in sorted(records, reverse=True):
            tag = (parts_of(name) or (0, ""))[1]
            if tag and tag != own:
                continue
            path = os.path.join(self.path, name)
            try:
                with open(path, "rb") as handle:
                    state = os.fstat(handle.fileno())
                    key = (name, state.st_ino, state.st_size, state.st_mtime_ns)
                    kept = self._record_kept
                    if kept is not None and kept[0] == key:
                        record = kept[1]
                    else:
                        record = Commit.read(handle.read())
                        self._record_kept = (key, record)
            except FileNotFoundError:
                raise Vanished("chunk engine: the commit record %s is gone" % (path,))
            except (OSError, ValueError) as err:
                if go_on:
                    return None, True
                raise self._unreadable(path, err)
            if record.index == uid:
                return record, False
        return None, False

    def _unreadable(self, where: str, err: Any) -> EngineError:
        return EngineError("chunk engine: the commit record of the index %s cannot be "
                           "read (%s): %s. To go on with the segments that are stored: "
                           "trailgrep engine repair --index %s"
                           % (self.name, where, err, self.name))

    def _every(self) -> Tuple[List[Segment], List[Tuple[int, str]],
                              Dict[str, Tuple[str, int, str, int]]]:
        """Every segment file in the folder, oldest first, whatever it was written
        for, with the commit records and the receipts, from one listing."""
        for _ in range(8):
            names, records, receipts = self._entries()
            names = self._with_written(names)
            listed = set(names)
            found: List[Segment] = []
            vanished = False
            with self._guard:
                for name in names:
                    segment = self._open.get(name)
                    if segment is None:
                        path = os.path.join(self.path, name)
                        try:
                            segment = Segment(path, self.formats.open_index,
                                              sliced=self.formats.sliced)
                        except EngineError:
                            if os.path.exists(path):
                                raise
                            vanished = True  # merged away since the folder was listed
                            break
                        self._open[name] = segment
                    found.append(segment)
                if not vanished:
                    for name in [name for name in self._open if name not in listed]:
                        del self._open[name]  # the map is closed when nothing reads it
                    return found, records, receipts
        raise EngineError("chunk engine: the segments of the index %s keep changing"
                          % (self.name,))

    def _with_written(self, names: List[str]) -> List[str]:
        """The names of the segment files a listing gave, with those of the segments
        this holder of the lock wrote in the place of others and has not committed
        (`_pending`) where the listing does not show them.

        A listing is not the truth about a file its reader made a moment ago: a
        folder that is shared or mounted over a network can list a new name late.
        The look of a rewrite that lacked its own new segment gave a commit record
        that named neither it nor what it replaced, and the replaced segments were
        then removed: every event of a merge was gone, and its call had answered.
        What the holder wrote it knows without a listing, so the segment is opened
        by its name; when it is not there after all, the look fails (`_every`)."""
        if not self._pending or not self._mine():
            return names
        own = set(segment_id + SUFFIX for segment_id in list(self._pending))
        return names if own.issubset(names) else sorted(own.union(names))

    def read_view(self) -> Survey:
        """The segments and any publication gaps from one listing."""
        return self.survey()

    def live(self) -> List[Segment]:
        """The segments a search reads: those no other segment replaces and the commit
        record does not say are removed."""
        return self.read_view().live()

    def checked_view(self) -> Tuple[Survey, List[Segment]]:
        """`read_view` for `verify`, which says of every published event whether it
        can be read, and the segments of new events the look does not count although
        their receipt says "published" when it is asked for by its name.

        A look leaves a segment out when the folder lists no receipt for it and the
        receipt is there by its name (`_gaps`): the segment was published while the
        folder was listed, and the next look has it. Where the folder leaves the
        name of the receipt out (`_unlisted`), every look is without the segment,
        and a count of the index is short by its events. So the look is taken again
        for as long as a writer looks for its reservation, and what is left then is
        handed back, to be counted as not verified. A look that was not read by the
        newest commit record (`_behind`) is taken again as well.

        Handed back with them are the segments the look has without a receipt and
        cannot answer for (`settled_view`): one that has none, and one whose receipt
        says "published" after every look that left it out."""
        found, unsettled = self.settled_view()
        patience: Optional[Iterator[bool]] = None
        while True:
            held = set(segment.id for segment in found.unacked) | set(found.publishing)
            late = []
            for segment in found.loose:
                if segment.replaces or segment.id in held:
                    continue
                try:
                    name = receipt_name(segment.id, segment.size, segment.index_uid)
                    if not os.path.getsize(os.path.join(self.path, name)):
                        late.append(segment)
                except (OSError, ValueError):
                    pass          # no receipt, or an id no receipt can be named for
            if not late and not self._behind(found):
                return found, [segment for segment, _ in unsettled]
            if patience is None:
                patience = self._receipt_looks()
            if not next(patience, False):
                return found, late + [segment for segment, _ in unsettled]
            self._look_again()
            found, unsettled = self.settled_view()

    def left_out(self, segments: Sequence[Segment], every: bool = False) -> List[str]:
        """What became of segments of new events that a reader left out of what it
        read because its look had no receipt for them (`Survey.unacked`): `ABSENT`,
        `APART` or `LATE` for each, in their order. It is asked when the reader is
        done. One `ABSENT` is enough to make an answer partial, so nothing is asked
        after the first unless `every`.

        The receipt is asked for by its name, and what it holds is read. A
        reservation or the proof of a cancellation settles it: only a reservation
        can change, so the events were not acknowledged before the reader began, and
        what it read is whole without them (`APART`). A receipt that is not there
        does not say what became of the segment, so the index is looked at again:
        the segment is `LATE` when a commit record or a receipt speaks for it in
        that look (`Survey.confirms`), else `ABSENT`, as it is when that look fails
        or is not sure of itself.

        A receipt that says "published" was once taken for one a writer had finished
        while the reader read, and the answer without the segment was called exact.
        It can as well have been there before the reader looked. The look asks for
        the receipt of such a segment twice before it takes it to have none
        (`_asked`, `_gaps`), and a shared folder or a store that answered "no such
        file" both times for a receipt its listing left out had its segment in the
        look as one without a receipt: two, three or four such answers gave a search
        without events that had been acknowledged, with the total called exact, and
        a verification that passed an index it had counted short. Which of the two
        it was, nothing that is stored says. So `LATE` settles nothing about what
        the reader read: the reader takes its look again, which has the segment
        (`ChunkEngine.search`, `settled_view`)."""
        said: List[str] = []
        after: Any = None             # the look after the reader's; False: none to go by
        for segment in segments:
            verdict = self._receipt_says(segment)
            if verdict is None:
                if after is None:
                    try:
                        after = self._look_after()
                    except EngineError:
                        after = False     # a look that fails makes no answer exact
                    if after is not False and after.doubted:
                        after = False
                verdict = LATE if after is not False and after.confirms([segment.id]) \
                    else ABSENT
            said.append(verdict)
            if verdict == ABSENT and not every:
                break
        return said

    def _receipt_says(self, segment: Segment) -> Optional[str]:
        """For `left_out`: what the receipt of a segment says when it is asked for by
        its name now; None when there is none. One that cannot be read says nothing
        that would make an answer exact."""
        try:
            length = self._receipt_at(receipt_name(segment.id, segment.size,
                                                   segment.index_uid))
        except ValueError:
            return None               # an id no receipt can be named for
        except EngineError:
            return ABSENT
        if length is None:
            return None
        return APART if length else LATE

    def _look_after(self) -> Survey:
        """For `left_out`: a look at the index as it is now."""
        return self.survey()

    def missing_receipt(self, segment: Segment) -> bool:
        """Whether a reader that left a segment out because its look had no receipt
        for it has to say that what it read is not whole (`left_out`). It has, unless
        the receipt is a reservation or the proof of a cancellation: this reader does
        not take its look again, and a receipt that says "published" may have been
        there before it looked."""
        return self.left_out([segment])[0] != APART

    def settled_view(self, look: Optional[Callable[[], Survey]] = None
                     ) -> Tuple[Survey, List[Tuple[Segment, str]]]:
        """A look for a reader that answers with figures of the index (`read_view`,
        or `look` when it is given), and the segments of new events it left out
        that the reader cannot answer for, each with what `left_out` said of it.

        A look without such a segment is handed back as it is, and nothing more is
        asked. Else every segment the look has without a receipt is asked about
        (`left_out`). While one is `LATE` the look is taken again, `RECEIPT_LOOKS`
        looks at most: the next one has the segment, unless the store goes on
        answering that its receipt is not there. What is handed back with the last
        look are the segments that are `ABSENT`, those that are still `LATE`, and
        every segment without a receipt of a look that is not sure of itself
        (`Survey.doubted`)."""
        take = look or self.read_view
        found = take()
        left = RECEIPT_LOOKS
        while True:
            left -= 1
            if not found.unacked:
                return found, []
            if found.doubted:
                return found, [(segment, ABSENT) for segment in found.unacked]
            said = list(zip(found.unacked, self.left_out(found.unacked, every=True)))
            if not left or not any(verdict == LATE for _, verdict in said):
                return found, [(segment, verdict) for segment, verdict in said
                               if verdict != APART]
            self.refresh()
            found = take()

    def write(self, segment_id: str, chunks: Sequence[Tuple[ChunkInfo, bytes]],
              token_index: bytes, kinds: Dict[str, int], replaces: Sequence[str] = (),
              opstamp: int = 0, created: Optional[float] = None,
              index_uid: Any = CURRENT, receipt: Optional[bool] = None,
              before_receipt: Optional[Callable[[str, int], None]] = None) -> str:
        """Write a new segment (`segment.pack_segment`) and return where it is.
        `index_uid` is the identity of the index the segment is for. A merge and a
        rewrite, which hold the lock, leave it out and get the index as it is now; the
        writer of new events, which holds none and may take long, names the one it
        started with. `receipt`: whether that index goes by receipts, for a segment of
        new events; such a segment is part of the index when this returns, by its
        receipt (`receipt.py`), and when the receipt cannot be written this raises and
        the segment is part of nothing. Left out, the settings are asked."""
        uid, acked = self._writing(index_uid, receipt, replaces)

        def reserve(size: int) -> None:
            if not self._create_receipt(receipt_name(segment_id, size, uid), PENDING):
                raise FileExistsError("the segment already has a receipt")

        path = write_segment(self.path, segment_id, chunks, token_index, kinds, replaces,
                             opstamp, created, self.formats.index_end(token_index), uid,
                             reserve if acked and fcntl is not None else None,
                             stands=not acked and not replaces)
        self._wrote(segment_id, replaces)
        if acked:
            try:
                size = os.path.getsize(path)
            except OSError as err:
                raise EngineError("chunk engine: cannot look at %s: %s" % (path, err))
            if before_receipt is not None:
                try:
                    before_receipt(segment_id, size)
                except Exception:
                    # No receipt was sent. Do not leave a stored but unpublished
                    # segment looking like an event whose receipt was lost.
                    self._refuse(segment_id, size, uid)
                    raise
            self._acknowledge(segment_id, size, uid)
        return path

    def _writing(self, index_uid: Any, receipt: Optional[bool],
                 replaces: Sequence[str]) -> Tuple[Optional[str], bool]:
        """For `write`: the identity the segment names, and whether it gets a receipt.
        Only a segment of new events does: one that replaces others is part of the
        index by the commit record that names it."""
        gated = receipt
        if index_uid is CURRENT:
            index_uid, asked = self.identity()
            gated = asked if gated is None else gated
        elif gated is None and not replaces:
            gated = self.identity()[1]
        return index_uid, bool(gated) and not replaces

    def _acknowledge(self, segment_id: str, size: int, uid: Optional[str]) -> None:
        """Write the receipt of a segment of new events that was just stored
        (`receipt.py`): from here on it is part of the index. The segment is in its
        place for good before its receipt is made, so that no failure leaves a receipt
        without a segment."""
        try:
            name = receipt_name(segment_id, size, uid)
            if fcntl is None:  # no conditional replacement, keep exclusive creation
                done = self._create_receipt(name, b"")
            else:
                done = self._publish_receipt(name)
        except (OSError, ValueError) as err:
            error = EngineError("chunk engine: cannot confirm receipt %s: %s" % (segment_id, err))
            error.unknown = True
            error.pending = {"kind": "receipt", "segment": segment_id, "size": size,
                             "written": time.time()}
            raise error
        if not done:
            self._check_prior_receipt(segment_id, size, uid)

    def _publish_receipt(self, name: str) -> bool:
        """Turn the reservation this writer made into the receipt of its segment
        (`_finish_receipt`), and look again while the reservation cannot be found.

        A shared or a network folder can answer "no such file" for a moment for a
        file this process linked into it a few milliseconds before. The writer that
        took that answer at its word asked next what had become of its publication
        (`acknowledged`), and that question settles a publication nobody finishes by
        cancelling it: the writer cancelled its own, and the call that had stored
        the events failed with "cancelled during recovery".

        So the reservation is looked for again, after pauses that grow, for
        `RECEIPT_WAIT_SECONDS` at most (`_receipt_looks`). The looking ends at once
        when the receipt is there and is no reservation any more
        (`_receipt_settled`): somebody published or cancelled it, and waiting
        changes nothing. False when it was not published here; what became of it is
        then asked as before (`_check_prior_receipt`). Only the writer waits: whoever
        settles a publication of another (`acknowledged`) takes a reservation that is
        not there for what it is."""
        looks = self._receipt_looks()
        while True:
            try:
                if self._finish_receipt(name, b""):
                    return True
            except OSError as err:
                # A stale handle: the folder has forgotten the file behind a name it
                # gave out a moment ago, as a network folder can. It is looked for
                # again like one that is not there.
                if err.errno != errno.ESTALE:
                    raise
            if self._receipt_settled(name) or not next(looks, False):
                return False

    def _receipt_looks(self) -> Iterator[bool]:
        """When a writer looks again for the reservation it made: each time this is
        asked for the next look it pauses first, twice as long as the time before,
        from `RECEIPT_FIRST_PAUSE` to `RECEIPT_LONGEST_PAUSE`, and it ends when
        `RECEIPT_WAIT_SECONDS` have gone by since the first look."""
        pause, until = RECEIPT_FIRST_PAUSE, time.monotonic() + RECEIPT_WAIT_SECONDS
        while True:
            left = until - time.monotonic()
            if left <= 0:
                return
            time.sleep(min(pause, left))
            pause = min(pause * 2, RECEIPT_LONGEST_PAUSE)
            yield True

    def _receipt_settled(self, name: str) -> bool:
        """Whether the receipt under this name is there and is no reservation: it was
        published (it is empty) or cancelled (it is void, or a cancellation that was
        cut: `_receipt_length`). False when it is not there, or cannot be looked at
        just now, or is the reservation still."""
        try:
            return self._receipt_length(name) != len(PENDING)
        except FileNotFoundError:
            return False
        except OSError as err:
            if err.errno != errno.ESTALE:
                raise
            return False

    def _check_prior_receipt(self, segment_id: str, size: int, uid: Optional[str]) -> None:
        """A worker resolving a checkpoint can win the race to this name with a
        void receipt. The original writer must not report that as a successful add."""
        verdict = self.acknowledged(segment_id, size, uid)
        if verdict is True:
            return
        if verdict is False:
            raise EngineError("chunk engine: publication of segment %s was cancelled "
                              "during recovery" % segment_id, status=409)
        error = EngineError("chunk engine: cannot confirm the existing receipt of segment "
                            "%s" % segment_id, status=503)
        error.unknown = True
        error.pending = {"kind": "receipt", "segment": segment_id, "size": size,
                         "written": time.time()}
        raise error

    def _create_receipt(self, name: str, data: bytes) -> bool:
        """Install the complete receipt exclusively, without an empty-file window."""
        target = os.path.join(self.path, name)
        if os.path.exists(target):
            return False
        temporary = "%s.%s.tmp" % (target, os.urandom(8).hex())
        try:
            with open(temporary, "xb") as out:
                out.write(data)
                out.flush()
                os.fsync(out.fileno())
            try:
                os.link(temporary, target)
            except FileExistsError:
                if not _linked(temporary, target):
                    return False
            sync_folder(self.path)
            return True
        finally:
            _drop(temporary)

    def _finish_receipt(self, name: str, data: bytes) -> bool:
        """Only a pending receipt can change. The inode lock serializes the
        writer and recovery without taking the whole index's maintenance lock.
        Empty means committed, so cancellation never truncates to zero.

        A cancellation is two writes, the bytes of `VOID` and the cut to their
        length, and its writer can be killed between them. What it leaves is a
        cancellation (`receipt.cancelled`) and no reservation: nobody can publish
        it, and whoever cancels next, with the lock on the inode held, writes both
        again and so finishes it. True when the receipt holds `data` because of
        this call."""
        path = os.path.join(self.path, name)
        try:
            with open(path, "r+b") as handle:
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
                if not os.path.samestat(os.fstat(handle.fileno()), os.stat(path)):
                    return False
                held = handle.read(len(PENDING) + 1)
                if held != PENDING and not (data and held != data and cancelled(held)):
                    return False
                if data:
                    handle.seek(0)
                    handle.write(data)
                    handle.flush()
                handle.truncate(len(data))
                os.fsync(handle.fileno())
                return True
        except FileNotFoundError:
            return False

    def _cancel(self, name: str) -> None:
        if not self._create_receipt(name, VOID) and fcntl is not None:
            self._finish_receipt(name, VOID)

    def _refuse(self, segment_id: str, size: int, uid: Optional[str]) -> None:
        """Keep proof of cancellation if the checkpoint was saved but its answer
        lost. On failure, leave the input available for inspection."""
        try:
            self._cancel(receipt_name(segment_id, size, uid))
        except (EngineError, OSError, ValueError):
            pass

    def acknowledged(self, segment_id: str, size: int, uid: Optional[str],
                     written: float = 0.0) -> Optional[bool]:
        """Settle an interrupted publication before its caller sends anything again.

        A void receipt that stands is the proof of a cancellation by itself: only one
        of "publish" and "cancel" can replace a reservation, under the lock on its
        inode. So the answer is no whether the segment is still stored or a sweep has
        removed it. A writer that asked after the segment was removed was otherwise
        told "it cannot be told" for ever. Without that lock a void receipt may have
        been made beside a receipt that a commit record has since retired, so the
        segment must be seen to be part of nothing as well.

        The proof has no age at which it ends. A sweep puts an old void receipt away
        into the record of the cancelled publications of the index and removes it
        after that (`_put_away`); so the receipt is asked for first and the record
        second, and the answer is no from either. Before, the receipt was removed
        after seven days and nothing was kept in its place: a job that was started
        again later than that was told "it cannot be told", because a cancelled
        publication then looked like one that was published, merged twice and
        emptied. That one is still told so: no record holds its name, and nothing
        that is stored says what became of it.

        The receipt is asked for by its name as well as in the look: the listing of
        a shared folder can leave a file out that is there (`survey`)."""
        try:
            name = receipt_name(segment_id, size, uid)
            if fcntl is not None:
                # Absence can mean a lost committed receipt. Never turn that
                # evidence gap into an apparent cancellation.
                self._finish_receipt(name, VOID)
            else:
                self._cancel(name)
            found = self.survey()
        except (EngineError, OSError, ValueError) as err:
            return False if getattr(err, "status", None) == 404 else None
        if found.uid != uid:
            return False
        if found.confirms([segment_id]):
            return True
        if fcntl is None:
            return False if name in found.voids and any(
                segment.id == segment_id and segment.size == size
                for segment in found.loose) else None
        try:
            if name in found.voids or self._void(name) or self._voided(name, uid):
                return False
        except OSError:
            pass
        return None

    def _void(self, name: str) -> bool:
        """Whether the receipt under this name is a void one, asked of the file: one
        that is whole, or a cancellation that was cut (`receipt.cancelled`)."""
        try:
            with open(os.path.join(self.path, name), "rb") as handle:
                return cancelled(handle.read(len(PENDING) + 1))
        except FileNotFoundError:
            return False

    def _voided(self, name: str, uid: Optional[str]) -> bool:
        """Whether the void receipt under this name was put away: whether the record
        of the cancelled publications of the index with this identity holds the name
        (`_put_away`). The record is read a block at a time and is not kept."""
        try:
            with open(os.path.join(self.path, voided_name(uid)), "rb") as handle:
                return voided_in(handle.read, name)
        except FileNotFoundError:
            return False

    def _put_away(self, looked: Survey, now: float) -> None:
        """Put the old void receipts of the index away, with the lock held.

        A void receipt is the proof that a publication was cancelled, and whoever
        asks about that publication must get that answer however late it asks. As a
        file of its own it is a name in every listing of the index, for good. So a
        void receipt that is older than `_void_age`, and whose segment is not stored
        any more, is put away: its name is added to one record, a file of names
        that is only ever added to (`receipt.voided_name`), the record is made to
        last, and only then is the receipt removed. The proof is in one of the two
        places at every moment, and `acknowledged` asks them in that order.

        A receipt whose segment is still stored stays: without it the segment would
        look like one that lost its receipt (`Survey.unacked`). So does every one
        when the record cannot be written; the next sweep tries again. A name that
        is in the record already, because its receipt could not be removed the time
        before, is not added twice: the record is gone through once for that.

        Where a reservation cannot be replaced under a lock on its inode a void
        receipt proves nothing without its segment (`acknowledged`), and nothing
        would read the record: there an old void receipt is removed, as before.

        A void receipt that is not as long as `VOID` is a cancellation that was cut
        between its two writes (`_finish_receipt`). Whoever sweeps holds the lock of
        the index, and finishes it here; it is put away when it is old, counted
        from then."""
        old = []
        for name in looked.voids:
            parts = receipt_parts(name)
            try:
                seen = os.stat(os.path.join(self.path, name))
                if seen.st_size != len(VOID) and fcntl is not None \
                        and self._finish_receipt(name, VOID):
                    continue
                written = seen.st_mtime
            except OSError:
                continue
            if parts is not None and now - written > self._void_age() \
                    and not os.path.lexists(os.path.join(self.path, parts[0] + SUFFIX)):
                old.append(name)
        if not old:
            return
        if fcntl is not None:
            try:
                with open(os.path.join(self.path, voided_name(looked.uid)), "ab+") as record:
                    record.seek(0)
                    new = set(old) - voided_among(record, old)
                    if new:
                        size = record.seek(0, os.SEEK_END)
                        if size:
                            record.seek(size - 1)
                        record.write(voided_lines(new, record.read(1)))
                        record.flush()
                    os.fsync(record.fileno())
                sync_folder(self.path)
            except OSError:
                return
        for name in old:
            try:
                os.unlink(os.path.join(self.path, name))
            except OSError:
                pass

    def _wrote(self, segment_id: str, replaces: Sequence[str]) -> None:
        """A segment was written. One that replaces others is part of the index for
        its writer from now, and for everyone else from the commit record that names
        it (`remove`, `retire`)."""
        if replaces and self._mine():
            self._pending.add(segment_id)

    def discard(self, segment_ids: Sequence[str]) -> List[str]:
        """Remove segments this process has just written, by their ids: they turned
        out to be for an index that is gone, or are a rewrite that was not committed.
        Their receipts go first. What cannot be removed stays; it is not read
        (`strangers`, `Survey.loose`).

        What the caller concluded does not decide alone: it concluded it from answers
        of the store, and a store can carry a call out and answer it with an error.
        So the commit records that are stored are read first. A segment one of them
        speaks for is or was part of an index (`_spoken_for`): then the caller was
        wrong, and nothing is removed. Nothing is removed either when what is stored
        cannot be looked at. Returns the ids this call did not remove, none when it
        removed every one: those that are left stored, and those that were not there
        in a folder that holds a commit record, which a merge may have taken in. An
        index that was rewritten always has a record, so where there is none nothing
        took the segment in: whoever deleted the index took it away, or it was never
        written. A caller that tells someone to send events again asks."""
        wanted = set(segment_ids)
        try:
            records, receipts = self._entries()[1:]
            if self._spoken_for(wanted):
                return sorted(wanted)
        except EngineError as err:
            # No folder: nothing is stored. Anything else: it cannot be told.
            return [] if err.status == 404 else sorted(wanted)
        kept = set()
        for name, parts in receipts.items():
            if parts[0] in wanted:
                try:
                    os.unlink(os.path.join(self.path, name))
                except FileNotFoundError:
                    pass
                except OSError:
                    kept.add(parts[0])      # then its segment stays as well
        for segment_id in segment_ids:
            if segment_id in kept:
                continue
            try:
                os.unlink(os.path.join(self.path, segment_id + SUFFIX))
            except FileNotFoundError:
                if records:
                    kept.add(segment_id)    # not there counts: this did not remove it
            except OSError:
                kept.add(segment_id)
        return sorted(kept)

    def take_back(self, segment_ids: Sequence[str], uid: Any = None) -> List[str]:
        """`discard` for a writer that holds no lock: one of new events, which found
        its index gone after it had written. The commit records are read and the
        segments removed with the lock of the index held. Without it another writer
        named a segment in a commit record between the two, and the record then
        named a segment that was gone. The lock is not waited for: when somebody has
        it, nothing is removed. Returns what `discard` returns; every id when the
        lock was not had, and none when there is no folder to lock. `uid`: the
        identity of the index they were written for, which a bucket goes by
        (`IndexBucket.take_back`); in a folder the lock is all it takes."""
        try:
            with self.locked(wait=False) as held:
                if held:
                    return self.discard(segment_ids)
        except EngineError as err:
            if err.status == 404:
                return []
        return sorted(set(segment_ids))

    def _spoken_for(self, wanted: Any) -> set:
        """Of some segment ids, those a commit record that is stored names, as part of
        its index or as removed from it. Every stored record is read, whatever index
        it is for and whatever its number; there are one or two. A record that went
        while they were read was replaced by a newer one, so they are listed again.
        An `EngineError` when the records cannot be listed or read: then nothing is
        known of any of the ids."""
        for _ in range(LOOKS):
            found = set()
            try:
                for _, name in self._records():
                    record = self._record_named(name)
                    found.update(key for key in wanted
                                 if key in record.segments or key in record.removed)
            except FileNotFoundError:
                continue
            except (OSError, ValueError) as err:
                raise EngineError("chunk engine: the commit records of the index %s cannot "
                                  "be read: %s" % (self.name, err))
            return found
        raise EngineError("chunk engine: the commit records of the index %s keep changing"
                          % (self.name,))

    def _record_named(self, name: str) -> Commit:
        """The commit record stored under this name. FileNotFoundError when there is
        none, ValueError when what is there is no record."""
        with open(os.path.join(self.path, name), "rb") as handle:
            return Commit.read(handle.read())

    def committed(self, uid: Optional[str]) -> Optional[int]:
        """The number of the newest commit record of the index `uid` that this object
        has read or written; None when it has none. A writer of new events takes it
        before it writes, to be able to say later that nothing was committed since
        (`unwritten`)."""
        known = [self._record_read, self._own]
        kept = self._record_kept
        if kept is not None:
            known.append((kept[1].number, kept[1].index))
        numbers = [found[0] for found in known if found is not None and found[1] == uid]
        return max(numbers) if numbers else None

    def unwritten(self, segment_ids: Sequence[str], found: Survey, since: Any = None) -> bool:
        """Whether it is proved that none of these segments of new events was ever
        stored and that none can still come to be: for `ChunkEngine.resolve`, asked
        about a write that could not see what became of its rename
        (`segment.write_segment`). `found` is a look at the index; `since` the number
        of the newest commit record the writer knew before it wrote (`committed`).

        That a segment is not there proves nothing. It may have been stored, merged
        into another and emptied since by retention or a deletion, and then nothing
        that is stored speaks for it (`acknowledged`): told "not stored", its writer
        would send events again that were deleted. Two things do prove it.

        The temporary file of the write is still there. A segment is written under a
        temporary name and renamed, and a rename that was carried out leaves none.
        It is removed here: without it nothing can be renamed any more.

        Or no commit was made since the writer began: the record it knew is the one
        the look went by, and is still the newest (`_newest_still`). A segment that
        was stored leaves an index only by a merge, a deletion or retention, and each
        writes a record. So one that is not there, asked for before the records are,
        never was.

        "Not there" is believed only when it is said each time and the folder does
        not list the segment (`asked`). False when one of them is there, when neither
        proof holds, and when the folder does not answer."""
        try:
            names = self._names()
            for segment_id in segment_ids:
                final = segment_id + SUFFIX
                left = False
                for name in names:
                    if name.startswith(final + ".") and name.endswith(".tmp"):
                        try:
                            os.unlink(os.path.join(self.path, name))
                            left = True
                        except FileNotFoundError:
                            pass             # renamed by now, or removed: no proof
                try:
                    asked(os.path.join(self.path, final), os.stat,
                          "the segment %s cannot be looked at" % (final,))
                    return False
                except FileNotFoundError:
                    pass
                if not left and not self._newest_still(found, since):
                    return False
        except (OSError, EngineError):
            return False
        return bool(segment_ids)

    def _newest_still(self, found: Survey, since: Any) -> bool:
        """For `unwritten`: whether the commit record with the number `since` is the
        one a look went by, and no commit was made after it (`_crossed`)."""
        record = found.record
        return type(since) is int and record is not None and record.index == found.uid \
            and record.number == since and not self._crossed(found)

    def retire(self, segments: Sequence[Segment]) -> None:
        """Take away segments that a merge has just replaced. A search that still has
        such a file open goes on reading it; in a bucket the objects stay for a while
        instead (`IndexBucket.retire`)."""
        self.remove(segments)

    # -- the commit record ---------------------------------------------------------

    def commit(self, removing: Sequence[Segment] = (), found: Optional[Survey] = None) -> bool:
        """Write the next commit record: the index as whoever holds the lock has made
        it, without the segments in `removing`. What this holder wrote in the place of
        other segments is part of the index from here on, and what it replaced or
        removes is not, for every reader. False when the record would say what the
        newest one says already, and nothing was written.

        The record gets the number after the one this holder's rewrite started from
        and is written only if no record has that number. When one has, somebody else
        rewrote the index meanwhile: this holder lost the lock without noticing (a
        lease that ran out), and must not publish a rewrite of an index that is no
        longer as it read it. It raises, and nothing it wrote is part of the index."""
        found = self._agreed(removing, found)
        base = self._base if self._base is not None and self._mine() else found.newest
        if found.newest > base:
            raise self._overtaken()
        replaced = set(name for segment in found.found for name in segment.replaces)
        dead = replaced | set(segment.id for segment in removing) | found.removed
        stored = dict((segment.id, segment.size) for segment in found.found)
        record = Commit(base + 1, found.uid,
                        dict((key, size) for key, size in stored.items() if key not in dead),
                        (key for key in dead if key in stored), time.time(), self._owner)
        old = found.record
        if old is not None and not found.lost and not found.resized and not found.unread \
                and old.segments == record.segments and old.removed == record.removed:
            return False
        if not self._publish(record):
            raise self._overtaken()
        if self._mine():
            self._base = record.number
            self._pending = set()
            self._own = (record.number, record.index)
        # The record speaks for every segment a receipt stood for: the receipts go,
        # before anything else is removed.
        self._settle(list(found.receipts.values()) + found.spare)
        self._drop_records([name for number, name in found.records if number < record.number])
        return True

    def _agreed(self, removing: Sequence[Segment] = (),
                found: Optional[Survey] = None) -> Survey:
        """The look a commit record is written from: `found`, or one taken now, that
        holds what whoever writes the record knows of the index.

        A record is the look it is written from, without the segments it takes away.
        A listing can be behind what its reader did a moment ago: a folder that is
        shared or mounted over a network, and some stores, list a new name late or
        go on listing what was there before. From a look without the segment a merge
        had just written came a record that named neither it nor what it replaced,
        and every event of the merge was gone. From a look that went by the record
        before the one this holder wrote came a record of the index as it had been:
        it named a segment a deletion had removed, or, after a second merge of
        segments that were merged already, held every event twice.

        So the look is compared with what the holder knows (`_forgotten`) and taken
        again while it lacks something, with the pauses and for the time a writer
        looks for its reservation (`_receipt_looks`, `RECEIPT_WAIT_SECONDS`). After
        that this raises, and at once for a look that was handed in, or when what a
        rewrite read is out of the index already: no record is written, nothing is
        removed, and the index is as it was."""
        patience: Optional[Iterator[bool]] = None
        while True:
            looked = self.survey() if found is None else found
            lacks, stale = self._forgotten(looked, removing)
            if not lacks:
                return looked
            if stale:
                raise EngineError(
                    "chunk engine: this rewrite of the index %s read segments that are "
                    "not part of it any more (%s): the listing it read them from was "
                    "behind. Nothing of this rewrite is part of the index. Run it again: "
                    "it starts from the index as it is now."
                    % (self.name, ", ".join(lacks[:UNLISTED_NAMED])), status=409)
            if patience is None:
                patience = self._receipt_looks()
            if found is not None or not next(patience, False):
                raise EngineError(
                    "chunk engine: the listing of the index %s does not show what this "
                    "rewrite knows is stored (%s), %s seconds after it was first looked "
                    "for. A commit record written from it would leave events out or hold "
                    "them twice, so none was written and nothing was removed: the index "
                    "is as it was. Run the operation again; a folder that is shared into "
                    "a virtual machine or mounted over a network can list its files "
                    "late, and %s allows more time"
                    % (self.name, "; ".join(lacks[:UNLISTED_NAMED]), RECEIPT_WAIT_SECONDS,
                       RECEIPT_WAIT_VARIABLE), status=503)
            self._look_again()

    def _forgotten(self, looked: Survey,
                   removing: Sequence[Segment]) -> Tuple[List[str], bool]:
        """What a look lacks of what the writer of the next commit record knows, in
        words, and whether it is the writer that is behind and not the look.

        The writer knows three things without a listing. The segments it wrote in the
        place of others and has not committed (`_pending`) are stored. The commit
        record its first look went by, or the one it wrote last, is the newest or
        older than the newest, while its rewrite goes on from that one. And, where it
        wrote something in the place of others, the segments it takes away were part
        of the index when it read them, under the lock it still holds, so they still
        are: when the look says they are out of it, removed by the record or replaced
        by a segment the record names, they were read from a look that was behind,
        and what was written from them would be in the index a second time.

        A segment to take away that the look does not show is asked for by its name.
        One that is stored was left out of the listing: the record would not say that
        it is removed, and its receipt would stand. One that is not stored is gone.
        To take away what is out of the index already, with nothing written in its
        place, changes nothing and lacks nothing: the second of two removals of one
        segment is that.

        A look that shows a record after the one this rewrite goes on from lacks
        nothing: somebody else rewrote the index, and `commit` says that."""
        mine = self._mine()
        if mine and self._base is not None and looked.newest > self._base:
            return [], False
        pending = set(self._pending) if mine else set()
        seen = set(segment.id for segment in looked.found)
        lacks = ["the segment %s it wrote" % (key,) for key in sorted(pending - seen)]
        own = self._own
        if mine and own is not None and self._base == own[0] and looked.record is not None \
                and looked.record.index == own[1] and looked.record.number < own[0]:
            lacks.append("the commit record %d it has read or written" % (own[0],))
        # Out of the index by something other than what this holder wrote and has not
        # committed: the record says so, or a segment that is not one of those took it
        # in or replaces it. `looked.removed` does not say that: in an index without a
        # record it holds what the holder's own new segment replaces (`_merged`), and
        # a rewrite that is correct read exactly those.
        settled = [segment for segment in looked.found if segment.id not in pending]
        said = looked.record.removed if looked.record is not None else frozenset()
        gone = said | self._merged(settled, looked.record, said)
        before = set(name for segment in settled for name in segment.replaces)
        out = sorted(segment.id for segment in removing
                     if segment.id in gone or segment.id in before)
        if out and pending and not lacks:
            return out, True
        lacks += ["the segment %s it read" % (segment.id,) for segment in removing
                  if segment.id not in seen and segment.id not in out
                  and self._has(segment.id + SUFFIX)]
        return lacks, False

    def _settle(self, names: Sequence[str]) -> None:
        """Remove receipts that have done their work, by their names: a commit record
        names their segments, or says they are out of the index. It is an error when
        one cannot be removed, because a segment must not be removed while its
        receipt stands; the index is as the record says, and `sweep` tries again."""
        for name in names:
            try:
                os.unlink(os.path.join(self.path, name))
            except FileNotFoundError:
                pass
            except OSError as err:
                raise EngineError("chunk engine: cannot remove the receipt %s of the index "
                                  "%s: %s" % (name, self.name, err))

    def _settle_one(self, segment: Segment) -> None:
        """Before a segment is removed: remove the receipt that says it is published,
        by the name such a receipt has.

        The receipts a commit and a sweep remove are those their look listed. A
        folder that is shared into a virtual machine or mounted over a network can
        leave a name out of a listing, and the receipt of a segment that was merged
        away then stood on with no record that spoke for it: every look after that
        found a published segment that is not stored, and called the index damaged.
        A receipt that is not empty stays. It is a cancellation, which is kept for
        the writer it answers, or a reservation, which its writer settles."""
        try:
            name = receipt_name(segment.id, segment.size, segment.index_uid)
        except ValueError:
            return                # an id no receipt can be named for
        path = os.path.join(self.path, name)
        try:
            if self._receipt_length(name):      # the file is asked, not its size alone
                return
            os.unlink(path)
        except FileNotFoundError:
            pass
        except OSError as err:
            raise EngineError("chunk engine: cannot remove the receipt %s of the index "
                              "%s: %s" % (name, self.name, err))

    def start(self, uid: Optional[str]) -> Tuple[str, List[str]]:
        """With the lock held, before the settings of a new index are written: write
        its first commit record, which names no segment. From its first moment the
        index has a record, so that one found without a record is known to have lost
        it. Returns the name of that record, and the names of the records that were
        stored before it, for `started`.

        Those are what an index of the name that is gone left, or the records of
        another creator that is at work at the same moment: which, the first settings
        decide (`write_meta`). They were once removed here, and a creator that then
        found the settings of the other one in place had taken its record away.

        The record has the number of the newest one that is stored, and 1 when there
        is none: its name carries the identity of this creation, so it takes no name
        from another record. It once had the number after the newest. Where that was
        a record of the index another creator had made, this one stood for a moment
        with the next number of that index: a commit of the index at that moment took
        the number after it, and the numbers of the index had a gap (`commit`,
        `_crossed` and `IndexBucket._unchanged` take a record for the newest when
        the next number is not stored)."""
        records = self._records()
        record = Commit(records[-1][0] if records else 1, uid, {}, (), time.time(),
                        self._owner)
        if not self._publish(record):
            raise self._overtaken()
        return name_of(record.number, record.index), [name for _, name in records]

    def started(self, record: str, older: Sequence[str], made: bool) -> None:
        """After `start` and the write of the first settings. `made`: this call wrote
        them, so the records that were there before it are of nothing and go. Not
        `made`: another creator's settings are there and its index is the index; the
        record of this call goes, by its name, and nothing else."""
        self._drop_records(older if made else [record])

    def _records(self) -> List[Tuple[int, str]]:
        """The commit records that are stored now, as `(number, name)`, in order."""
        return self._entries()[1]

    def _overtaken(self) -> EngineError:
        return EngineError(
            "chunk engine: the index %s was rewritten by another writer while this one "
            "was rewriting it: the lock or the lease of this one ended before it was "
            "done. Nothing of this rewrite is part of the index. Run it again: it starts "
            "from the index as it is now." % (self.name,), status=409)

    def _publish(self, record: Commit) -> bool:
        """Store a commit record under its name, which is its number and the index it
        is for, only when nothing has that name. False when something has.

        The answer of the link does not say which. A shared folder can carry a call
        out and answer it with an error, and answer a request it was sent twice with
        "file exists" for the file the first one made. So after any answer but a plain
        yes the name is read: the record is stored exactly when what is there is this
        record, and the name is taken when it is another one. When what is there
        cannot be read, this says that it cannot be told. Whichever it was, what the
        holder wrote is removed on the way out only when no stored record names it
        (`discard`). The temporary file is not the record: it goes when it can, and
        with `sweep` when it cannot, and a record that is stored is not called
        unwritten for it."""
        final = os.path.join(self.path, name_of(record.number, record.index))
        temporary = "%s.%d.%s.tmp" % (final, os.getpid(), os.urandom(4).hex())
        data = record.pack()
        refused: Optional[OSError] = None
        try:
            with open(temporary, "wb") as out:
                out.write(data)
                out.flush()
                os.fsync(out.fileno())
            try:
                os.link(temporary, final)      # fails when the name is taken
            except FileExistsError as err:
                # Taken by this link itself, when the name holds the file that was
                # linked (`_linked`). Else what is under the name is read, below.
                if not _linked(temporary, final):
                    refused = err
            except OSError as err:
                refused = err
        except OSError as err:
            raise EngineError("chunk engine: cannot write the commit record of the index "
                              "%s: %s" % (self.name, err))
        finally:
            # From the link on the record is published. A temporary file that
            # cannot be removed must not make this say that it was not written:
            # its writer would take away the segments the record names.
            _drop(temporary)
        if refused is not None:
            try:
                stored = self._holds(final, data)
            except OSError as err:
                raise EngineError("chunk engine: it cannot be told whether the commit "
                                  "record %s of the index %s was stored (%s, then %s). Run "
                                  "the operation again." % (os.path.basename(final),
                                                            self.name, refused, err))
            if stored is None and not isinstance(refused, FileExistsError):
                raise EngineError("chunk engine: cannot write the commit record of the "
                                  "index %s: %s" % (self.name, refused))
            if not stored:
                return False
        try:
            sync_folder(self.path)
        except OSError:
            pass                         # as `sync_folder` itself: it is stored
        return True

    @staticmethod
    def _holds(path: str, data: bytes) -> Optional[bool]:
        """Whether the file at `path` holds exactly `data`; None when there is no such
        file. An `OSError` when it cannot be read."""
        try:
            with open(path, "rb") as handle:
                return handle.read(len(data) + 1) == data
        except FileNotFoundError:
            return None

    def _drop_records(self, names: Sequence[str]) -> None:
        """Remove commit records a newer one has taken the place of, by their names:
        the oldest first, and none after one that could not be removed, so that the
        numbers of the records that are stored never have a gap. With that, a record
        is the newest exactly when the next number is not stored."""
        for name in sorted(names, key=lambda name: (number_of(name) or 0, name)):
            try:
                os.unlink(os.path.join(self.path, name))
            except FileNotFoundError:
                pass
            except OSError:
                return

    def seal_due(self, found: Survey, force: bool = False) -> bool:
        """Whether `seal` has something to write: a segment of new events that no
        commit record names and that is `SEAL_SECONDS` old (`seal_wait` when that is
        not set), or any with `force`."""
        fresh = found.unsealed()
        if not fresh:
            return False
        wait = self.seal_wait if SEAL_SECONDS is None else SEAL_SECONDS
        return force or time.time() - min(segment.created for segment in fresh) >= wait

    def seal(self, force: bool = False) -> bool:
        """With the lock held: name the segments of new events in a commit record,
        when that is due (`seal_due`). True when a record was written. The look is
        one that holds what this holder knows of the index (`_agreed`)."""
        found = self._agreed()
        return self.seal_due(found, force) and self.commit(found=found)

    def repair(self, without_record: bool = False,
               unacknowledged: Optional[str] = None,
               prepare: Optional[Callable[[List[Segment]], List[Segment]]] = None
               ) -> Tuple[List[str], bool, List[Segment], List[Segment]]:
        """With the lock held: go on without the segments the commit record or a
        receipt names and that are not stored, and with the ones whose size is not
        what it says as they are now. Returns the ids of the lost ones. Their events
        are gone from the index; nothing else is changed. What a lost segment had
        replaced is not taken back into the index, even where it is still stored: the
        record does not say which segment replaced which.

        When the record itself is gone or cannot be read, nothing says which of the
        stored segments are part of the index, and this refuses: a segment that was
        written in the place of others may be a merge or a deletion that was never
        completed, or one that was, and taking the wrong one brings back events that
        were deleted or has events there twice. With `without_record` it goes on all
        the same: the segments are taken by what they say of each other (and those of
        new events by their receipts, where the index has them), and a new record is
        written of that.

        It refuses as well, whatever it was told, where what is stored can be read as
        two different indexes (`undecided`): two segments that hold the same events
        and that nothing tells apart, or a segment that says the record is not the
        newest the index had. Nothing is changed, and the error says what was found
        and what there is to choose.

        `unacknowledged`: what to do with the segments of new events that have no
        receipt of any kind and are not being written just now (`Survey.unacked`,
        `UNACKED_AFTER`). They are not part of the index. For `ADOPT`, `prepare`
        stages replacements that omit deleted and expired events. A single record
        takes in the surviving events. `DROP` removes the segments. Left out, they
        stay as they are, to be looked at.

        Returns `(the ids of the lost segments, whether a record was written, the
        segments without a receipt that were found, the segments of new events that
        were taken without a receipt because the record is lost)` (`Survey.assumed`)."""
        if unacknowledged not in (None, ADOPT, DROP):
            raise EngineError("chunk engine: what to do with segments that have no receipt "
                              "is %s or %s, not %r" % (ADOPT, DROP, unacknowledged), status=400)
        found = self.survey(go_on=True)
        patience = self._receipt_looks()
        while found.doubted and next(patience, False):
            self._look_again()
            found = self.survey(go_on=True)
        if found.doubted:
            # With the lock held no commit comes between two looks. The folder does
            # not list its newest commit record, and the segments that record names
            # look like segments without a receipt (`_gaps`): none is touched.
            after = name_of(found.record.number + 1, found.record.index)
            if self._has(after):
                raise self._listed_late([after])
            raise EngineError(
                "chunk engine: the folder of the index %s lists a commit record that is "
                "not stored in it. Nothing was changed. Run the command again when the "
                "folder lists what it holds" % (self.name,))
        if found.unread and not without_record:
            raise self._recordless(found)
        undecided = self.undecided(found)
        if undecided:
            raise self._undecided(undecided)
        wrote = False
        if found.lost or found.resized or found.unread:
            wrote = self.commit(found=found)
        # Not one whose receipt is there when it is asked for by its name now,
        # published or reserved: the look was told otherwise, by its listing and by
        # two questions. `DROP` removes a segment for good, and does not go by an
        # answer: it takes the name of the receipt first (`_fenced`).
        bare = self._older(found.unacked, UNACKED_AFTER)
        if unacknowledged == DROP:
            bare = [segment for segment in bare if self._fenced(segment)]
        else:
            bare = [segment for segment in bare if not self._receipted(segment)]
        if bare and unacknowledged == ADOPT:
            if prepare is None:
                raise EngineError("chunk engine: adoption requires a deletion and retention check")
            changed = prepare(bare)
            # Do not write receipts first. Even one would expose the original
            # segment before its filtered replacement had been committed.
            self._look_again()
            current = self.survey()
            pending = {segment.id for segment in current.unacked}
            if current.uid != found.uid or any(segment.id not in pending for segment in bare):
                raise self._overtaken()
            current.found.extend(bare)
            wrote = self.commit(removing=changed, found=current) or wrote
            if changed:
                self._delete(changed)
                self._look_again()
        elif bare and unacknowledged == DROP:
            self._delete(bare)
            self._look_again()
        return list(found.lost), bool(wrote), bare, list(found.assumed)

    def _recordless(self, found: Survey) -> EngineError:
        """Why `repair` does not go on by itself when the commit record is gone."""
        rewritten = len([segment for segment in found.found if segment.replaces])
        return EngineError(
            "chunk engine: the commit record of the index %s is not stored or cannot be "
            "read, so nothing says which of its %d stored segments are part of it. %d of "
            "them were written in the place of others (a merge or a deletion); whether "
            "that was ever completed, and what a deletion took out, was in the record. "
            "Nothing was changed. Put the record back from a copy. Or go on without "
            "it, with the segments taken by what they say of each other, which can "
            "bring back events that were deleted and have merged events there twice: "
            "trailgrep engine repair --index %s --without-record"
            % (self.name, len(found.found), rewritten, self.name), status=409)

    def footers_due(self, found: Sequence[Segment], force: bool = False) -> bool:
        """Whether `write_footers` has something to write. Never in a folder."""
        return False

    def write_footers(self, force: bool = False) -> bool:
        """In a bucket, write the object that holds the footers of the segments once
        more, for readers that have none of them (`IndexBucket.write_footers`). A
        folder has no such object: its files are at hand."""
        return False

    def refresh(self) -> None:
        """Forget what was kept of the last look at the index. A folder keeps nothing."""

    def overdue(self, found: Sequence[Segment]) -> bool:
        """Whether `sweep` has something to remove now, given what `segments` has just
        returned. In a folder a merge removes what it replaced at once, so that is
        what was written for another index of this name, and a rewrite that was never
        committed and is old."""
        return bool(self._strange) or bool(self._stale(self._loose)) or bool(self._spare)

    def _stale(self, loose: Sequence[Segment]) -> List[Segment]:
        """Of some segments no commit record names, those written `STALE_SECONDS` ago:
        nobody is about to commit them. The ones without a receipt of any kind
        (`Survey.unacked`) are kept for `UNACKED_SECONDS`: one of them may be a
        segment that lost its receipt, and `repair` can take it in."""
        held = self._unacked
        return self._older([segment for segment in loose if segment.id not in held],
                           STALE_SECONDS) \
            + self._older([segment for segment in loose if segment.id in held],
                          UNACKED_SECONDS)

    def _abandoned(self, looked: Survey) -> List[Segment]:
        # Pending markers can become real receipts after listing. A sweep must
        # fence the writer first, then remove data on a later, fresh look.
        old = self._stale([item for item in looked.loose if item.id not in looked.publishing])
        # A segment is nobody's only by the newest commit record. A look that may
        # have been read across a commit, or that a listing left the newest record
        # out of, took a segment the record names for one nothing names: such a
        # look removes none. The records are asked for by their names (`_crossed`).
        if old and (looked.doubted or self._crossed(looked)):
            return []
        # Nor is a rewrite nobody's that says the record is behind (`_ahead`): the
        # record that named it is not stored, and it may hold the only copy of events.
        kept = set(segment.id for segment in self._ahead(looked)) if old else ()
        # And none goes whose receipt is there when it is asked for by its name now,
        # published or reserved: the look that called the segment abandoned was told
        # otherwise, by a listing and by one question, and what is removed here is
        # removed with its receipt, for good. A segment the look has without a
        # receipt of any kind is not removed on an answer at all: the name of its
        # receipt is taken first (`_fenced`).
        bare = set(segment.id for segment in looked.unacked)
        return [segment for segment in old if segment.id not in kept
                and (self._fenced(segment) if segment.id in bare
                     else not self._receipted(segment))]

    def _receipted(self, segment: Segment) -> bool:
        """Whether a segment of new events has a receipt that is no cancellation,
        asked for by its name."""
        if segment.replaces:
            return False
        try:
            length = self._receipt_at(receipt_name(segment.id, segment.size,
                                                   segment.index_uid))
        except ValueError:
            return False              # an id no receipt can be named for
        return length is not None and length != len(VOID)

    def _fenced(self, segment: Segment) -> bool:
        """Before a segment of new events that a look has without a receipt is
        removed: take the name of its receipt with the proof of a cancellation,
        which is written only when nothing has that name. True when the proof
        stands there, written by this call or before it: the segment is no part of
        the index and will not be. False when the name is taken by anything else, or
        when it cannot be told: the segment stays.

        That a segment has no receipt is what a look was told: by a listing, and by
        each of the questions it asked for the receipt by its name (`_asked`,
        `_gaps`). A shared folder, or a store, that goes on answering "not there"
        for a receipt that is there answers the question before the removal the
        same way (`_receipted`). A sweep took a published segment that was older
        than `UNACKED_SECONDS` for one its writer had left, and removed it; so did
        `repair` when it was told to drop the segments without a receipt. The
        events were gone for good, and where the receipt could not be read to be
        removed either, the index had a receipt without a segment and was called
        damaged. A name is taken by one writer only, whatever is answered about it
        (`_create_receipt`), so a receipt that is there keeps its segment however
        often it is said not to be. The proof stays, as that of any cancelled
        publication does: it is what a writer that asks later is told
        (`acknowledged`)."""
        try:
            name = receipt_name(segment.id, segment.size, segment.index_uid)
        except ValueError:
            return True               # an id no receipt can be named for
        try:
            return self._create_receipt(name, VOID) or self._void(name)
        except OSError:
            return False

    def _void_age(self) -> float:
        """How old a void receipt is when it is put away (`VOID_SECONDS`)."""
        return VOID_SECONDS

    def _older(self, segments: Sequence[Segment], seconds: float) -> List[Segment]:
        """Of some segments, those that were written more than `seconds` ago."""
        now = time.time()
        old = []
        for segment in segments:
            try:
                if now - os.stat(segment.path).st_mtime > seconds:
                    old.append(segment)
            except OSError:
                pass
        return old

    def remove(self, segments: Sequence[Segment]) -> None:
        """Take segments out of the index: say so in a commit record, then remove
        them. What the holder of the lock wrote in their place is part of the index
        from that record on."""
        self.commit(segments)
        self._delete(segments)

    def _delete(self, segments: Sequence[Segment]) -> None:
        """Remove segment files that are not part of the index. The receipt that
        says a segment is published goes before the segment, by its name."""
        for segment in segments:
            self._settle_one(segment)
            try:
                os.unlink(segment.path)
            except FileNotFoundError:
                pass
            except OSError as err:
                raise EngineError("chunk engine: cannot remove %s: %s" % (segment.path, err))

    def sweep(self) -> None:
        """Remove what a finished or dead writer left: replaced and removed segments,
        segments that were written for another index of this name, rewrites that were
        never committed and are old, commit records a newer one took the place of,
        and old temporary files. Call it with the lock held."""
        looked = self.survey()
        found = looked.found
        replaced = set(name for segment in found for name in segment.replaces)
        # Receipts nothing needs go before any segment does.
        self._settle(looked.spare + looked.stray)
        self._delete([segment for segment in found
                      if segment.id in replaced or segment.id in looked.removed]
                     + looked.strange + self._abandoned(looked))
        self._drop_records(_others(looked))
        self._strange, self._loose, self._spare = [], [], []
        now = time.time()
        try:
            names = os.listdir(self.path)
        except OSError:
            return
        for name in looked.publishing.values():
            try:
                if now - os.stat(os.path.join(self.path, name)).st_mtime > STALE_SECONDS:
                    self._finish_receipt(name, VOID)
            except OSError:
                pass
        # A void receipt outlives the segment it kept out: it is what tells the
        # writer of a cancelled publication to send its events again. An old one is
        # put away, and its name is kept for as long as the index is.
        self._put_away(looked, now)
        for name in names:
            if not name.endswith(".tmp"):
                continue
            path = os.path.join(self.path, name)
            try:
                if now - os.stat(path).st_mtime > STALE_SECONDS:
                    os.unlink(path)
            except OSError:
                pass
