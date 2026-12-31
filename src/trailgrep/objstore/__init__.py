"""Object storage behind one small interface.

Backends: a local folder, Amazon S3 and S3-compatible stores, Google Cloud Storage and
Azure Blob Storage. See docs/spec/api.md, section 5. Keys always use `/` as the
separator, whatever the backend, and `list` returns them in key order.
"""

from __future__ import annotations

import contextlib
import inspect
import io
import os
import re
import shutil
import threading
import time
import uuid
import weakref
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, BinaryIO, Callable, Dict, Iterator, List, Optional, Tuple, Union
from urllib.parse import parse_qsl, unquote, urlparse

try:
    import fcntl
except ImportError:  # pragma: no cover - not on Windows
    fcntl = None  # type: ignore

try:  # typing.Protocol exists from Python 3.8
    from typing import Protocol
except ImportError:  # pragma: no cover
    Protocol = object  # type: ignore

UTC = timezone.utc
COPY_CHUNK = 1 << 20
# LocalStore writes new objects here first, then moves them into place.
TMP_DIR = ".trailgrep-tmp"

Data = Union[bytes, bytearray, memoryview, BinaryIO]


class ObjectStoreError(Exception):
    """The store cannot do what was asked: a bad URL, a missing setting, a refused call."""


class InvalidKey(ObjectStoreError, ValueError):
    """The key is empty, malformed, or points outside the store."""


class ObjectChanged(ObjectStoreError):
    """The object under a key is not the one that was asked for: it was replaced, or
    written to, after it was listed.

    key: the key. expected: the etag that was asked for. found: the etag of what the
    store holds under the key now, when the store said it.
    """

    def __init__(self, key: str, expected: str, found: Optional[str] = None):
        ObjectStoreError.__init__(
            self, "%s changed after it was listed: its etag was %s and is %s now"
            % (key, expected, found or "another one"))
        self.key = key
        self.expected = expected
        self.found = found


@dataclass(frozen=True)
class ObjectInfo:
    """One stored object.

    etag changes whenever the content changes. S3 supplies it; a local folder derives it
    from the file size and modification time.
    """

    key: str
    size: int
    etag: str
    last_modified: datetime


class ObjectStore(Protocol):
    """What ingest and collect need from object storage."""

    def list(self, prefix: str = "") -> Iterator[ObjectInfo]:
        """Yield every object whose key starts with `prefix`, in key order."""

    def open(self, key: str) -> BinaryIO:
        """Return a binary stream over the object. Raises FileNotFoundError if absent.

        The built-in stores also take `etag`, the etag a listing gave for the object,
        and then read that object or raise ObjectChanged. A store need not: see
        `open_listed`, which is how a listed object is opened."""

    def put(self, key: str, data: Data) -> None:
        """Store `data` (bytes or a binary stream) under `key`, replacing any old object."""

    def exists(self, key: str) -> bool:
        """True when an object is stored under `key`."""

    def delete(self, key: str) -> None:
        """Remove the object. Deleting a missing object is not an error."""


def read_range(store: Any, key: str, start: int, length: int) -> bytes:
    """`length` bytes of an object from byte `start`; fewer when the object ends first.

    The built-in stores answer this with one ranged request (`read_range` on the store).
    A store of a plugin that has no such method is read from its beginning up to the
    end of the range, which is correct and slow. Raises FileNotFoundError when the
    object is absent.
    """
    if start < 0 or length < 0:
        raise ValueError("a range starts at 0 or later and has a length of 0 or more")
    if length == 0:
        return b""
    ranged = getattr(store, "read_range", None)
    if ranged is not None:
        return ranged(key, start, length)
    with store.open(key) as stream:
        left = start
        while left > 0:
            skipped = stream.read(min(left, COPY_CHUNK))
            if not skipped:
                return b""
            left -= len(skipped)
        parts = []
        left = length
        while left > 0:
            piece = stream.read(min(left, COPY_CHUNK))
            if not piece:
                break
            parts.append(piece)
            left -= len(piece)
        return b"".join(parts)


def list_folded(store: Any, prefix: str, delimiter: str) -> Iterator[ObjectInfo]:
    """The objects under `prefix` whose keys do not hold `delimiter` after the prefix.

    It is the listing of one level: with `/` as the delimiter, the objects of a folder
    without those of the folders in it. The built-in stores ask the service for exactly
    that (`list_folded` on the store), so a prefix that holds a million objects in
    folders is listed in one request. A store of a plugin without the method is listed
    whole and filtered here, which gives the same answer.
    """
    if not delimiter:
        return store.list(prefix)
    folded = getattr(store, "list_folded", None)
    if folded is not None:
        return folded(prefix, delimiter)
    return _unfolded(store.list(prefix), len(prefix), delimiter)


def put_if_absent(store: Any, key: str, data: bytes) -> Optional[bool]:
    """Store `data` under `key` only when no object is stored there.

    True: the object was stored, and nobody else stored one first. False: an object
    was already there, and it was left alone. None: the store cannot make that
    promise (a store of a plugin without the method, a client or a service that does
    not take the condition), and nothing was written: the caller has to find out who
    came first in another way.

    The built-in stores ask the service for it (`put_if_absent` on the store): Amazon
    S3 with `If-None-Match: *`, Google Cloud Storage with
    `x-goog-if-generation-match: 0`, Azure Blob Storage with `If-None-Match: *`, and a
    local folder with a hard link, which the file system makes for one writer only.
    """
    conditional = getattr(store, "put_if_absent", None)
    if conditional is None:
        return None
    return conditional(key, data)


def put_if_match(store: Any, key: str, data: bytes, etag: str) -> Optional[bool]:
    """Replace the object under `key` with `data` only when the object stored there is
    still the one with this etag.

    True: it was replaced. False: another object is under the key by now, or none, and
    nothing was written. None: the store cannot make that promise (a store of a plugin
    without the method, a client or a service that does not take the condition, no
    etag to go by), and nothing was written.

    It is what keeps a request that arrives late from undoing a newer write: the
    condition travels with the request and is looked at when the store gets it. The
    built-in stores ask the service for it (`put_if_match` on the store): Amazon S3 and
    Azure Blob Storage with `If-Match`, Google Cloud Storage with the generation of the
    object (`x-goog-if-generation-match`), and a local folder under a lock of the
    store, by the size and the modification time of the file.
    """
    conditional = getattr(store, "put_if_match", None)
    if conditional is None or not etag:
        return None
    return conditional(key, data, etag)


def move(store: Any, source: str, target: str) -> bool:
    """Give the object under `source` the key `target`. Raises FileNotFoundError when
    no object is under `source`, and then none is under `target` because of this call.

    True: it was one step of the store (`move` on the store; a local folder renames
    the file), so the object was under one of the two keys at every moment and is
    under `target` only from then on. False: the store has no such step (a bucket, a
    store of a plugin without the method). The object was then copied to `target` and
    deleted under `source`; between the two it is under both keys, and it stays under
    both when the delete fails, which is not an error here: `target` holds it whole.

    Whoever deletes the object under `source` stops a move that has not finished: one
    that copies looks for the source once more after the copy, and takes the copy
    away again when the source is gone. So after such a delete, an object that is
    not under `target` will not come to be there.
    """
    mover = getattr(store, "move", None)
    if mover is not None:
        mover(source, target)
        return True
    with contextlib.closing(store.open(source)) as stream:
        data = stream.read()
    store.put(target, data)
    if not store.exists(source):
        store.delete(target)
        raise FileNotFoundError("%s was deleted while it was moved to %s" % (source, target))
    try:
        store.delete(source)
    except Exception:  # noqa: BLE001 - the object is under `target`, whole
        pass
    return False


#: The pauses, in seconds, before a small object that changes (a lease, the state of
#: a job, a receipt, a commit record) is read again from its first byte, after a read
#: that broke and could not be resumed: two more reads at most.
CONTROL_READ_PAUSES = (0.02, 0.08)


def read_current(store: Any, key: str) -> bytes:
    """Read one small mutable control object in full.

    A concurrent checkpoint may replace a broken GET before its range retry.
    Discard the prefix and reopen from byte zero. A caller that has consumed
    bytes, or needs a particular version of a source object, must not use this.
    """
    def read() -> bytes:
        with contextlib.closing(store.open(key)) as stream:
            return stream.read()

    return _read_control(read)


def _read_control(read: Callable[[], Any]) -> Any:
    """Retry a complete control read, never a write or a partly consumed stream."""
    from ..aws.s3 import IncompleteBody

    delays = iter(CONTROL_READ_PAUSES)
    while True:
        try:
            return read()
        except IncompleteBody:
            delay = next(delays, None)
            if delay is None:
                raise
            time.sleep(delay)


def read_tagged(store: Any, key: str) -> Tuple[bytes, str]:
    """A whole object, and the etag of exactly the object that was read; "" when the
    store does not say (a store of a plugin without the method). It is the etag a
    listing gives for that object, and the one `put_if_match` takes. Raises
    FileNotFoundError when the object is absent."""
    tagged = getattr(store, "read_tagged", None)
    if tagged is not None:
        # Discard the partial response's etag along with its bytes.
        return _read_control(lambda: tagged(key))
    return read_current(store, key), ""


def open_listed(store: Any, info: ObjectInfo
                ) -> Tuple[BinaryIO, Optional[Callable[[], None]]]:
    """Open the object a listing described, and not another one under its key.

    An object can be replaced between the listing and the read. Whoever then writes
    down "the object with this etag is done" has read other content than the etag
    stands for, and reads that content a second time when the next listing shows it
    under its own etag. So the read is held to the etag of the listing:

    - Amazon S3, a store that speaks its protocol, and Google Cloud Storage: the
      request carries `If-Match` when the client takes the condition (`IfMatch`, as
      the AWS SDK's does), and of any client the answer is looked at before a byte of
      the body is read: it names the object it carries. A body that is resumed
      after a broken connection asks for the rest of that same object (`If-Match`).
    - Azure Blob Storage: the request carries `If-Match`, and the answer is looked
      at in the same way.
    - A local folder: the size and the modification time of the file are those of
      the etag when it is opened, and still are after every read; bytes that were
      read after the file was written to are not handed out. That is as exact as
      the modification time the file system keeps. An etag that is not of the form
      the listing of a folder gives (a caller that names a file itself makes one
      up) is not one to hold a read to: the file is opened as it is.
    - Any other store (a plugin's, or a wrapper around a store that changes what
      `open` gives): it is opened as it is, because it cannot be told which object
      is meant. The object is looked up again after the read instead (below).

    Returns `(stream, confirm)`. `confirm` is None when nothing is left to check.
    Otherwise it is a function to call when the stream has been read, before
    anything is written down about the object: it raises ObjectChanged when what
    was read may not be the listed object. For a store that cannot hold the read to
    the listing, this is the only check, and it comes after the read: what was done
    with the bytes before it cannot be taken back.

    Raises ObjectChanged when the object under the key is another one already, and
    FileNotFoundError when there is none. An `info` without an etag is opened as it
    is.

    A store reads with the condition when the `open` of its class takes `etag`, as
    those of the built-in stores do; a stream that can look at its object once more
    has `confirm()`. A wrapper around a store passes all of this on by having
    `open_listed(info)` with the same result. Both are looked for on the class of
    the store, not on the store: a wrapper that hands every name it does not know on
    to the store it wraps is so not taken for one that reads with the condition, and
    neither is a class made from a built-in store with an `open` of its own.
    """
    kind = type(store)
    own = getattr(kind, "open_listed", None)
    if own is not None:
        return own(store, info)
    if not info.etag:
        return store.open(info.key), None
    if _takes_etag(kind):
        stream = store.open(info.key, etag=info.etag)
        return stream, getattr(stream, "confirm", None)
    return store.open(info.key), lambda: _still_listed(store, info)


#: Store class -> whether its `open` takes `etag` (`_takes_etag`).
_TAKES_ETAG = weakref.WeakKeyDictionary()  # type: weakref.WeakKeyDictionary


def _takes_etag(kind: type) -> bool:
    """True when `open` of a store class takes the etag of a listing."""
    known = _TAKES_ETAG.get(kind)
    if known is None:
        try:
            names = inspect.signature(getattr(kind, "open")).parameters
            known = "etag" in names or any(
                name.kind == name.VAR_KEYWORD for name in names.values())
        except (AttributeError, TypeError, ValueError):
            known = False
        _TAKES_ETAG[kind] = known
    return known


def _still_listed(store: Any, info: ObjectInfo) -> None:
    """Raise ObjectChanged when the store lists another object under the key of
    `info` now. An object that is not listed any more is not one that changed: what
    was read of it is all there is. A store that cannot list is not asked."""
    listing = getattr(store, "list", None)
    if listing is None:
        return
    for found in listing(info.key):
        # A listing is in key order, so the key itself comes before every longer one.
        if found.key == info.key and found.etag != info.etag:
            raise ObjectChanged(info.key, info.etag, found.etag)
        return


def _plain_etag(value: Any) -> str:
    """An etag the way a listing gives it: without the quotes of the header, and
    without the mark of a weak one."""
    text = str(value or "").strip()
    if text[:2] in ("W/", "w/"):
        text = text[2:]
    return text.strip('"')


def _unfolded(listing: Iterator[ObjectInfo], skip: int, delimiter: str
              ) -> Iterator[ObjectInfo]:
    for info in listing:
        if delimiter not in info.key[skip:]:
            yield info


def _read_all(stream: BinaryIO, length: int) -> bytes:
    """Up to `length` bytes of a stream, which is then closed."""
    try:
        parts = []
        left = length
        while left > 0:
            piece = stream.read(left)
            if not piece:
                break
            parts.append(piece)
            left -= len(piece)
        return b"".join(parts)
    finally:
        stream.close()


class _ListedFile(io.FileIO):
    """A file of a LocalStore that is read only for as long as it is the one a
    listing described.

    The size and the modification time of the open file are compared with the etag
    when it is opened and after every read, and ObjectChanged is raised instead of
    handing out bytes that were read after the file was written to. A file that was
    replaced by another one under the same name (as `LocalStore.put` does it) is
    read to its end: the open file is still the old one.
    """

    def __init__(self, path: str, key: str, etag: str):
        io.FileIO.__init__(self, path, "rb")
        self._key = key
        self._etag = etag
        self._changed: Optional[ObjectChanged] = None
        try:
            self.confirm()
        except BaseException:
            self.close()
            raise

    def confirm(self) -> None:
        """Raise ObjectChanged unless the file is still the one of the listing."""
        if self._changed is None and not self.closed:
            stat = os.fstat(self.fileno())
            found = "%x-%x" % (stat.st_size, stat.st_mtime_ns)
            if found != self._etag:
                self._changed = ObjectChanged(self._key, self._etag, found)
        if self._changed is not None:
            raise self._changed

    def readinto(self, buffer: Any) -> Optional[int]:
        count = io.FileIO.readinto(self, buffer)
        self.confirm()
        return count

    def read(self, size: Optional[int] = -1) -> Optional[bytes]:
        data = io.FileIO.read(self, -1 if size is None else size)
        self.confirm()
        return data

    def readall(self) -> bytes:
        data = io.FileIO.readall(self)
        self.confirm()
        return data


class _ListedReader(io.BufferedReader):
    """The stream over a `_ListedFile`. `confirm` looks at the file once more, for a
    reader that stops before the end or takes the error of a read for the end."""

    def confirm(self) -> None:
        self.raw.confirm()


#: For `LocalStore.put_if_match` between the threads of one process, and all there is
#: where files cannot be locked.
_SWAP_GUARD = threading.Lock()
#: How far the modification time of a file is moved past that of the file it replaces
#: when it would not be later by itself, in nanoseconds: the first that the file system
#: keeps.
_ETAG_STEPS = (1, 1000, 1000000, 1000000000, 2000000000)


@contextlib.contextmanager
def _swap_lock(folder: str) -> Iterator[None]:
    """One at a time, among the processes that use a folder as a store: the look at a
    file and its replacement in `LocalStore.put_if_match`."""
    with _SWAP_GUARD:
        if fcntl is None:  # pragma: no cover
            yield
            return
        with open(os.path.join(folder, "swap.lock"), "a+") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


class LocalStore(object):
    """Objects kept as files under one folder.

    Keys can never name a path outside the folder: `..`, absolute paths and symbolic
    links that lead out of it are refused. Symbolic links are not listed.
    """

    def __init__(self, root: str):
        self.root = os.path.realpath(os.fspath(root))

    def __repr__(self) -> str:
        return "LocalStore(%r)" % (self.root,)

    def _path(self, key: str) -> str:
        """Map a key to a file path inside the root, or raise InvalidKey."""
        if not isinstance(key, str) or not key or "\x00" in key:
            raise InvalidKey("invalid object key %r" % (key,))
        parts = key.split("/")
        if any(part in ("", ".", "..") for part in parts) or parts[0] == TMP_DIR:
            raise InvalidKey("invalid object key %r" % (key,))
        path = os.path.realpath(os.path.join(self.root, *parts))
        if os.path.commonpath([self.root, path]) != self.root or path == self.root:
            raise InvalidKey("object key %r points outside the store" % (key,))
        return path

    def list(self, prefix: str = "") -> Iterator[ObjectInfo]:
        """Yield every object whose key starts with `prefix`, in key order."""
        return self._walk(self.root, "", prefix)

    def _walk(self, folder: str, folder_key: str, prefix: str) -> Iterator[ObjectInfo]:
        try:
            with os.scandir(folder) as scan:
                entries = list(scan)
        except (FileNotFoundError, NotADirectoryError):
            return
        named = []
        for entry in entries:
            is_dir = entry.is_dir(follow_symlinks=False)
            # A folder sorts as `name/`, which gives the same order S3 returns.
            named.append((entry.name + "/" if is_dir else entry.name, is_dir, entry))
        named.sort(key=lambda item: item[0])
        for name, is_dir, entry in named:
            key = folder_key + name
            if is_dir:
                if not folder_key and name == TMP_DIR + "/":
                    continue
                # Enter a folder only when keys under it can match the prefix.
                if key.startswith(prefix) or prefix.startswith(key):
                    for info in self._walk(entry.path, key, prefix):
                        yield info
            elif key.startswith(prefix) and entry.is_file(follow_symlinks=False):
                try:
                    stat = entry.stat(follow_symlinks=False)
                except FileNotFoundError:  # removed while we were listing
                    continue
                yield ObjectInfo(
                    key=key,
                    size=stat.st_size,
                    etag="%x-%x" % (stat.st_size, stat.st_mtime_ns),
                    last_modified=datetime.fromtimestamp(stat.st_mtime, UTC),
                )

    def open(self, key: str, etag: Optional[str] = None) -> BinaryIO:
        """Return a binary stream over the object. Raises FileNotFoundError if absent.

        etag: the etag a listing gave for the object. The stream is then one over
        that file as it was listed: ObjectChanged is raised here when the size or the
        modification time of the file is another one by now, and by a read when the
        file was written to since (see `open_listed`). An etag that is not of the
        form `list` gives is not one of a listing, and the file is opened as it is."""
        return self._reader(key, etag)

    def _reader(self, key: str, etag: Optional[str]) -> BinaryIO:
        path = self._path(key)
        if not etag or not _LISTED_ETAG.match(etag):
            # No etag, or one that `list` cannot have given (a caller that names a
            # file itself makes one up): there is nothing to hold the read to.
            return open(path, "rb")
        return _ListedReader(_ListedFile(path, key, etag), _LISTED_BUFFER)

    def list_folded(self, prefix: str, delimiter: str) -> Iterator[ObjectInfo]:
        """The objects under `prefix` whose keys do not hold `delimiter` after it."""
        return _unfolded(self.list(prefix), len(prefix), delimiter)

    def read_range(self, key: str, start: int, length: int,
                   etag: Optional[str] = None) -> bytes:
        """`length` bytes of the object from byte `start`; fewer at its end. With
        `etag`: of the file as it was listed, else ObjectChanged (see `open`)."""
        with self._reader(key, etag) as handle:
            handle.seek(start)
            return handle.read(length)

    def open_from(self, key: str, offset: int, etag: Optional[str] = None) -> BinaryIO:
        """A binary stream over the object from byte `offset` to its end. Raises
        FileNotFoundError if absent. With `etag`: over the file as it was listed, else
        ObjectChanged (see `open`)."""
        handle = self._reader(key, etag)
        handle.seek(max(0, offset))
        return handle

    def put(self, key: str, data: Data) -> None:
        """Store `data` under `key`. Readers never see a half-written object."""
        path = self._path(key)
        tmp_dir = os.path.join(self.root, TMP_DIR)
        os.makedirs(tmp_dir, exist_ok=True)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = os.path.join(tmp_dir, uuid.uuid4().hex)
        try:
            with open(tmp, "wb") as handle:
                if isinstance(data, (bytes, bytearray, memoryview)):
                    handle.write(data)
                else:
                    shutil.copyfileobj(data, handle, COPY_CHUNK)
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def move(self, source: str, target: str) -> None:
        """Give the object under `source` the key `target` (see `move`). It is one
        step of the file system: the object is under one of the two keys at every
        moment, whole, and whoever asks afterwards finds it under `target` only."""
        path = self._path(target)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        os.replace(self._path(source), path)

    def read_tagged(self, key: str) -> Tuple[bytes, str]:
        """The object, and the etag `list` gives for exactly the file that was read
        (see `read_tagged`)."""
        with open(self._path(key), "rb") as handle:
            found = os.fstat(handle.fileno())
            return handle.read(), "%x-%x" % (found.st_size, found.st_mtime_ns)

    def put_if_match(self, key: str, data: bytes, etag: str) -> Optional[bool]:
        """Replace the object under `key` only when it is still the one with this etag
        (see `put_if_match`). The look and the replacement are one step for everyone
        who uses this method on the folder. The new file is always later than the one
        it replaces, however coarse the clock of the file system, so it has the etag of
        no file that was under the key before it: a file that is merely different from
        the last one can have the time, and with it the etag, of the one before that
        when three are written within one tick of the clock."""
        path = self._path(key)
        tmp_dir = os.path.join(self.root, TMP_DIR)
        os.makedirs(tmp_dir, exist_ok=True)
        tmp = os.path.join(tmp_dir, uuid.uuid4().hex)
        with _swap_lock(tmp_dir):
            try:
                found = os.stat(path)
            except FileNotFoundError:
                return False
            if "%x-%x" % (found.st_size, found.st_mtime_ns) != etag:
                return False
            try:
                with open(tmp, "wb") as handle:
                    handle.write(data)
                made = os.stat(tmp)
                for step in _ETAG_STEPS:
                    if made.st_mtime_ns > found.st_mtime_ns:
                        break
                    os.utime(tmp, ns=(made.st_atime_ns, found.st_mtime_ns + step))
                    made = os.stat(tmp)
                os.replace(tmp, path)
            except BaseException:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                raise
        return True

    def put_if_absent(self, key: str, data: bytes) -> Optional[bool]:
        """Store `data` under `key` unless an object is there (see `put_if_absent`)."""
        path = self._path(key)
        tmp_dir = os.path.join(self.root, TMP_DIR)
        os.makedirs(tmp_dir, exist_ok=True)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = os.path.join(tmp_dir, uuid.uuid4().hex)
        try:
            with open(tmp, "wb") as handle:
                handle.write(data)
            try:
                # A link is made by one writer only, and the object is whole at once.
                os.link(tmp, path)
            except FileExistsError:
                return False
            except OSError:
                # A file system without hard links: the file is made by one writer
                # only, and a reader may see it before all of it is written.
                try:
                    out = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
                except FileExistsError:
                    return False
                with os.fdopen(out, "wb") as handle:
                    handle.write(data)
            return True
        finally:
            try:
                os.unlink(tmp)
            except OSError:
                pass

    def exists(self, key: str) -> bool:
        """True when an object is stored under `key`."""
        return os.path.isfile(self._path(key))

    def delete(self, key: str) -> None:
        """Remove the object. Deleting a missing object is not an error."""
        try:
            os.unlink(self._path(key))
        except FileNotFoundError:
            pass


class S3Store(object):
    """Objects in one S3 bucket, under an optional key prefix.

    Works with Amazon S3 and with stores that speak its protocol. No third-party package
    is needed: the default client is `trailgrep.aws.s3.S3Client`. Any object with the same
    five methods (an AWS SDK client, for one) can be passed as `client` instead.

    region, endpoint, addressing_style, role_arn, external_id: settings for the default
        client. Each falls back to its environment variable (`TRAILGREP_S3_REGION`,
        `TRAILGREP_S3_ENDPOINT`, `TRAILGREP_S3_ADDRESSING_STYLE`, `TRAILGREP_S3_ROLE_ARN`,
        `TRAILGREP_S3_EXTERNAL_ID`).
    profile: a named profile from the shared AWS config files.

    Keys passed in and returned are relative to the prefix. The client is created on first
    use and is not copied to worker processes; each worker makes its own, and finds its
    own credentials.
    """

    scheme = "s3"
    env_prefix = "TRAILGREP_S3_"
    #: False once the client has turned out not to take `IfMatch` on a read.
    _if_match: Optional[bool] = None

    def __init__(self, bucket: str, prefix: str = "", client: Any = None,
                 region: Optional[str] = None, endpoint: Optional[str] = None,
                 addressing_style: Optional[str] = None, role_arn: Optional[str] = None,
                 external_id: Optional[str] = None, profile: Optional[str] = None):
        if not bucket:
            raise ObjectStoreError("an S3 store needs a bucket name")
        self.bucket = bucket
        prefix = prefix.strip("/")
        self.prefix = prefix + "/" if prefix else ""
        self._client = client
        self.region = region or self._env("REGION")
        self.endpoint = endpoint or self._env("ENDPOINT")
        self.addressing_style = (addressing_style or self._env("ADDRESSING_STYLE")
                                 or "auto").lower()
        if self.addressing_style not in ("auto", "virtual", "path"):
            raise ObjectStoreError("addressing style must be auto, virtual or path: %r"
                                   % (self.addressing_style,))
        self.role_arn = role_arn or self._env("ROLE_ARN")
        self.external_id = external_id or self._env("EXTERNAL_ID")
        self.profile = profile

    def _env(self, name: str) -> Optional[str]:
        return os.environ.get(self.env_prefix + name) or None

    def __repr__(self) -> str:
        return "%s(%r, %r)" % (type(self).__name__, self.bucket, self.prefix)

    def __getstate__(self) -> dict:
        state = dict(self.__dict__)
        state["_client"] = None
        return state

    def _make_client(self) -> Any:
        from trailgrep.aws.credentials import default_credentials
        from trailgrep.aws.s3 import S3Client
        try:
            credentials = default_credentials(
                role_arn=self.role_arn, external_id=self.external_id, profile=self.profile,
                region=self.region)
            return S3Client(region=self.region, credentials=credentials,
                            endpoint=self.endpoint, addressing_style=self.addressing_style)
        except ValueError as err:
            raise ObjectStoreError(str(err))

    @property
    def client(self) -> Any:
        """The S3 client, created on first use."""
        if self._client is None:
            self._client = self._make_client()
        return self._client

    def _full(self, key: str) -> str:
        if not isinstance(key, str) or not key:
            raise InvalidKey("invalid object key %r" % (key,))
        return self.prefix + key

    def list(self, prefix: str = "") -> Iterator[ObjectInfo]:
        """Yield every object whose key starts with `prefix`, in key order."""
        return self._listed(prefix, None)

    def list_folded(self, prefix: str, delimiter: str) -> Iterator[ObjectInfo]:
        """The objects under `prefix` whose keys do not hold `delimiter` after it; the
        service leaves the others out of its answer."""
        return self._listed(prefix, delimiter)

    def _listed(self, prefix: str, delimiter: Optional[str]) -> Iterator[ObjectInfo]:
        paginator = self.client.get_paginator("list_objects_v2")
        skip = len(self.prefix)
        asked = {"Bucket": self.bucket, "Prefix": self.prefix + prefix}
        if delimiter:
            asked["Delimiter"] = delimiter
        for page in paginator.paginate(**asked):
            for item in page.get("Contents") or ():
                key = item["Key"][skip:]
                if not key:
                    continue
                yield ObjectInfo(
                    key=key,
                    size=int(item["Size"]),
                    etag=str(item.get("ETag", "")).strip('"'),
                    last_modified=item["LastModified"],
                )

    def _get(self, key: str, etag: Optional[str], **asked: Any) -> Dict[str, Any]:
        """`get_object` for the key. With `etag`: only of the object a listing gave
        that etag for, else ObjectChanged.

        The condition goes with the request when the client takes it (`IfMatch`, as
        the AWS SDK's client does), so that the service does not start to send
        another object. Of every client the answer is looked at as well: it names
        the object it carries, and the body of another one is closed unread."""
        asked = dict(asked, Bucket=self.bucket, Key=self._full(key))
        if not etag:
            return self.client.get_object(**asked)
        reply = None
        if self._if_match is not False:
            try:
                reply = self.client.get_object(IfMatch='"%s"' % (_plain_etag(etag),), **asked)
            except TypeError:
                self._if_match = False  # a client of another make, without the condition
            except Exception as err:
                status, code = _status_of(err)
                if status == 412 or code == "PreconditionFailed":
                    raise ObjectChanged(key, etag)
                raise
        if reply is None:
            reply = self.client.get_object(**asked)
        found = _plain_etag(reply.get("ETag"))
        if found and found != _plain_etag(etag):
            close = getattr(reply.get("Body"), "close", None)
            if close is not None:
                close()
            raise ObjectChanged(key, etag, found)
        return reply

    def open(self, key: str, etag: Optional[str] = None) -> BinaryIO:
        """Return a binary stream over the object. Raises FileNotFoundError if absent.

        etag: the etag a listing gave for the object. The stream is then one over
        that object, and ObjectChanged is raised when another one is under the key
        by now (see `open_listed`)."""
        try:
            return self._get(key, etag)["Body"]
        except Exception as err:
            if _is_missing(err):
                raise FileNotFoundError(key)
            raise

    def read_range(self, key: str, start: int, length: int,
                   etag: Optional[str] = None) -> bytes:
        """`length` bytes of the object from byte `start`, in one ranged request; fewer
        at its end. Raises FileNotFoundError if the object is absent. With `etag`: of
        the object a listing gave that etag for, else ObjectChanged (see `open`)."""
        try:
            reply = self._get(key, etag, Range="bytes=%d-%d" % (start, start + length - 1))
        except Exception as err:
            if _is_missing(err):
                raise FileNotFoundError(key)
            if _is_past_the_end(err):
                return b""
            raise
        return _read_all(reply["Body"], length)

    def open_from(self, key: str, offset: int, etag: Optional[str] = None) -> BinaryIO:
        """A binary stream over the object from byte `offset` to its end, in one ranged
        request. Raises FileNotFoundError if the object is absent. With `etag`: over
        the object a listing gave that etag for, else ObjectChanged (see `open`)."""
        if offset <= 0:
            return self.open(key, etag)
        try:
            return self._get(key, etag, Range="bytes=%d-" % (offset,))["Body"]
        except Exception as err:
            if _is_missing(err):
                raise FileNotFoundError(key)
            raise

    def put(self, key: str, data: Data) -> None:
        """Store `data` (bytes or a binary stream) under `key`."""
        if isinstance(data, (bytearray, memoryview)):
            data = bytes(data)
        self.client.put_object(Bucket=self.bucket, Key=self._full(key), Body=data)

    def read_tagged(self, key: str) -> Tuple[bytes, str]:
        """The object, and the etag of exactly what was read (see `read_tagged`): the
        one the answer that carried the body names."""
        try:
            reply = self._get(key, None)
        except Exception as err:
            if _is_missing(err):
                raise FileNotFoundError(key)
            raise
        body = reply["Body"]
        try:
            return body.read(), _plain_etag(reply.get("ETag"))
        finally:
            close = getattr(body, "close", None)
            if close is not None:
                close()

    def _put_match(self, key: str, data: bytes, etag: str) -> None:
        """The write of `put_if_match`. ObjectChanged when it can tell without the
        service that the object is another one; NotImplementedError when the condition
        cannot be put to the service."""
        self.client.put_object(Bucket=self.bucket, Key=self._full(key), Body=data,
                               IfMatch='"%s"' % (_plain_etag(etag),))

    def put_if_match(self, key: str, data: bytes, etag: str) -> Optional[bool]:
        """Replace the object under `key` only when it is still the one with this etag
        (see `put_if_match`). None when the client or the service does not take the
        condition."""
        data = bytes(data)
        for attempt in range(_CONFLICT_TRIES):
            try:
                self._put_match(key, data, etag)
                return True
            except (TypeError, NotImplementedError):
                return None     # a client of another make, without the condition
            except ObjectChanged:
                return False
            except Exception as err:
                status, code = _status_of(err)
                if status == 412 or code == "PreconditionFailed" or _is_missing(err):
                    return False
                if status == 501 or code == "NotImplemented":
                    return None
                if status != 409:
                    raise
                # Another request for the key was under way: the service says to ask
                # again, and the answer is then one of those above.
                time.sleep(0.05 * (attempt + 1))
        return False

    def _put_absent(self, key: str, data: bytes) -> None:
        self.client.put_object(Bucket=self.bucket, Key=self._full(key), Body=data,
                               IfNoneMatch="*")

    def put_if_absent(self, key: str, data: bytes) -> Optional[bool]:
        """Store `data` under `key` unless an object is there (see `put_if_absent`).
        None when the client or the service does not take the condition."""
        data = bytes(data)
        for attempt in range(_CONFLICT_TRIES):
            try:
                self._put_absent(key, data)
                return True
            except TypeError:
                return None     # a client of another make, without the condition
            except Exception as err:
                status, code = _status_of(err)
                if status == 412 or code == "PreconditionFailed":
                    return False
                if status == 501 or code == "NotImplemented":
                    return None
                if status != 409:
                    raise
                # Another request for the key was under way: the service says to ask
                # again, and the answer is then one of the two above.
                time.sleep(0.05 * (attempt + 1))
        return False

    def exists(self, key: str) -> bool:
        """True when an object is stored under `key`."""
        try:
            self.client.head_object(Bucket=self.bucket, Key=self._full(key))
        except Exception as err:
            if _is_missing(err):
                return False
            raise
        return True

    def delete(self, key: str) -> None:
        """Remove the object. Deleting a missing object is not an error."""
        self.client.delete_object(Bucket=self.bucket, Key=self._full(key))


#: Times a conditional write is sent again when the service answers 409 (Conflict).
_CONFLICT_TRIES = 4
#: Bytes a file that is read as it was listed is read ahead: it is looked at after
#: every read, so the reads are kept few.
_LISTED_BUFFER = 256 * 1024
#: The etag `LocalStore.list` gives: size and modification time, in hexadecimal.
_LISTED_ETAG = re.compile(r"[0-9a-f]+-[0-9a-f]+\Z")


def _status_of(err: Exception) -> Tuple[int, str]:
    """The HTTP status and the error code a client error carries; `(0, "")` when it
    carries none."""
    response = getattr(err, "response", None)
    if not isinstance(response, dict):
        return 0, ""
    code = str((response.get("Error") or {}).get("Code", ""))
    status = (response.get("ResponseMetadata") or {}).get("HTTPStatusCode")
    try:
        return int(status or 0), code
    except (TypeError, ValueError):
        return 0, code


def _is_missing(err: Exception) -> bool:
    """True when a client error says the object does not exist."""
    response = getattr(err, "response", None)
    if not isinstance(response, dict):
        return False
    code = str((response.get("Error") or {}).get("Code", ""))
    return code in ("NoSuchKey", "404", "NotFound")


def _is_past_the_end(err: Exception) -> bool:
    """True when a client error says the range starts after the object's last byte."""
    response = getattr(err, "response", None)
    if not isinstance(response, dict):
        return False
    return str((response.get("Error") or {}).get("Code", "")) in ("InvalidRange", "416")


_S3_OPTIONS = ("region", "endpoint", "addressing_style", "role_arn", "external_id", "profile")
_GCS_OPTIONS = ("endpoint",)
_AZURE_OPTIONS = ("account", "endpoint")
_SECRET_WORDS = ("key", "secret", "token", "password", "sig", "sas")


def _options(url: str, query: str, allowed: tuple) -> dict:
    """Read the options in a store URL's query string. Secrets are refused there."""
    options = {}
    for name, value in parse_qsl(query, keep_blank_values=True):
        if name not in allowed:
            if any(word in name.lower() for word in _SECRET_WORDS):
                raise ObjectStoreError(
                    "credentials do not belong in a store URL, where they would be "
                    "logged; use environment variables instead (option %r)" % (name,))
            raise ObjectStoreError("unknown option %r in store URL %r; allowed: %s"
                                   % (name, url.split("?", 1)[0], ", ".join(allowed)))
        options[name] = value
    return options


#: scheme -> factory(url) for the stores a plugin added (`register_scheme`).
_SCHEMES: Dict[str, Callable[[str], "ObjectStore"]] = {}
_BUILT_IN_SCHEMES = ("file", "s3", "gs", "az")


def register_scheme(scheme: str, factory: Callable[[str], "ObjectStore"]) -> None:
    """Make `open_store` answer URLs of another scheme, for a plugin
    (`trailgrep.core.plugins`).

    `factory(url)` is given the whole URL and returns an object with the methods of
    `ObjectStore`. The built-in schemes (file, s3, gs, az) cannot be replaced: a
    connection that says `s3://` must mean the same store on every deployment.
    """
    name = (scheme or "").strip().lower() if isinstance(scheme, str) else ""
    if not name or not name.replace("+", "").replace("-", "").replace(".", "").isalnum():
        raise ValueError("not a URL scheme: %r" % (scheme,))
    if name in _BUILT_IN_SCHEMES:
        raise ValueError("the %s scheme is built in and cannot be replaced" % (name,))
    if not callable(factory):
        raise ValueError("the factory of the %s scheme must be callable" % (name,))
    _SCHEMES[name] = factory


def store_schemes() -> List[str]:
    """Every URL scheme `open_store` answers: the built-in ones, then the added ones."""
    return list(_BUILT_IN_SCHEMES) + sorted(_SCHEMES)


def open_store(url: str) -> ObjectStore:
    """Open the store a URL names.

    `file:///absolute/folder`, `s3://bucket/prefix`, `gs://bucket/prefix` or
    `az://container/prefix`. Options follow a `?`:

    - s3: `region`, `endpoint`, `addressing_style`, `role_arn`, `external_id`, `profile`
    - gs: `endpoint`
    - az: `account`, `endpoint`

    Nothing is contacted until the store is used.
    """
    parsed = urlparse(url)
    if parsed.scheme == "file":
        path = unquote(parsed.path)
        if parsed.netloc not in ("", "localhost") or not path.startswith("/"):
            raise ObjectStoreError("a file URL must look like file:///absolute/folder: %r" % (url,))
        return LocalStore(path)
    if parsed.scheme == "s3":
        if not parsed.netloc:
            raise ObjectStoreError("an S3 URL must look like s3://bucket/prefix: %r" % (url,))
        return S3Store(parsed.netloc, unquote(parsed.path),
                       **_options(url, parsed.query, _S3_OPTIONS))
    if parsed.scheme == "gs":
        if not parsed.netloc:
            raise ObjectStoreError("a GCS URL must look like gs://bucket/prefix: %r" % (url,))
        return GcsStore(parsed.netloc, unquote(parsed.path),
                        **_options(url, parsed.query, _GCS_OPTIONS))
    if parsed.scheme == "az":
        if not parsed.netloc:
            raise ObjectStoreError(
                "an Azure URL must look like az://container/prefix: %r" % (url,))
        return AzureBlobStore(parsed.netloc, unquote(parsed.path),
                              **_options(url, parsed.query, _AZURE_OPTIONS))
    added = _SCHEMES.get((parsed.scheme or "").lower())
    if added is not None:
        return added(url)
    raise ObjectStoreError(
        "unsupported object store URL %r: use file:///folder, s3://bucket/prefix, "
        "gs://bucket/prefix or az://container/prefix%s"
        % (url.split("?", 1)[0],
           "".join(", %s://" % name for name in sorted(_SCHEMES))))


# These build on the classes above, so they are imported last.
from .azure import AzureBlobStore  # noqa: E402
from .gcs import GcsStore  # noqa: E402

__all__ = [
    "AzureBlobStore", "GcsStore", "InvalidKey", "LocalStore", "ObjectChanged", "ObjectInfo",
    "ObjectStore", "ObjectStoreError", "S3Store", "list_folded", "move", "open_listed",
    "open_store", "put_if_absent", "put_if_match", "read_current", "read_range", "read_tagged",
    "register_scheme", "store_schemes",
]
