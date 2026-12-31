"""The lines a listener could not store when it stopped, kept on disk for its next start.

A stop of the server is an ordinary thing: an upgrade, a restart. What a listener had
taken in and could not hand to its receiver at that moment (the connection is paused,
storage is down, the part that stores is not there) is written here, and handed over
after the next start: every line once, in its order, with the time it was received and
the peer it came from. A kill is another matter: what is only in memory then is gone.

Where. `<data directory>/intake-spool/<listener id>.spool`, one file for each listener
that has lines waiting, and no folder while none has. Without a data directory (a
server in memory) nothing can be kept.

The file. Text, one JSON value on each line. The first line says what the file is, for
which listener, how many lines follow and the SHA-256 of what follows:

    {"trailgrep_intake_spool": 1, "listener_id": "lsn_...", "lines": 2, "sha256": "..."}
    ["<13>text of the line", "192.0.2.7", 1797768000.25, 20, "udp", "cr_..."]
    ["<13>the next one", "192.0.2.8", 1797768001.5, 16, "udp", "cr_..."]

A kept line is `[text, peer, received_at, bytes, transport, receiver_id]`: what the
listener's buffer holds of it, and the receiver it was taken in for.

Written whole or not at all. A file is written under another name, flushed to the disk
and then given its name, so a kill in the middle leaves the file that was there before
or the new one, never the half of one. A file that cannot be read all the same (a
count or a checksum that does not hold, text that is no kept line, a file of a newer
format) is not guessed at: `read` raises `Unreadable`, and the caller sets the file
aside (`set_aside`), says so, and starts without it.

Bounded. A file holds at most what a listener's buffer holds (`fit`).

Who. Only the process that runs the listeners reads lines out of the folder and writes
to it. Any process may ask how many lines wait (`count`) and what was set aside
(`aside`), which change nothing.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
from typing import Any, List, Optional, Sequence, Tuple

from .buffer import MAX_BYTES, MAX_LINES
from .listener import LINE_OVERHEAD

FOLDER = "intake-spool"
ENDING = ".spool"
#: What the name of a file that is being written ends in. One that a kill left behind
#: is never read, and is removed when the listeners next start (`sweep`).
SCRATCH = ".tmp"
#: What follows the listener's id in the name of a file that could not be read and was
#: set aside: `lsn_....unreadable-1`, then `-2` and so on.
ASIDE = ".unreadable-"
#: How many names are tried for a file that is set aside before it is left where it is.
ASIDE_NAMES = 1000
MARK = "trailgrep_intake_spool"
FORMAT = 1
#: The largest file that is read. Every byte of a line may take six in the file (the
#: text is written as ASCII), and a line has its peer, its time and its receiver beside
#: it, so this is well above what `fit` lets a file hold.
READ_MOST = 8 * MAX_BYTES
#: A listener's id as a file name: what `new_id` makes, and nothing that could leave
#: the folder. A listener with another id has no file, and nothing of it is kept.
_NAME = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
_CHUNK = 1024 * 1024

#: `(text, peer, received_at, bytes, transport, receiver_id)`
Line = Tuple[str, str, float, int, str, str]


class Unreadable(Exception):
    """A file of kept lines that cannot be read as one. The message says why."""


def fit(lines: Sequence[Line], max_lines: int = MAX_LINES,
        max_bytes: int = MAX_BYTES) -> int:
    """How many of the lines, from the oldest, one file may hold: what a listener's
    buffer holds, counted as the buffer counts. At least one, as the buffer takes one
    line of any size when it is empty."""
    total = 0
    for count, line in enumerate(lines):
        total += int(line[3]) + LINE_OVERHEAD
        if count and (count >= max_lines or total > max_bytes):
            return count
    return len(lines)


def _line(value: Any) -> Line:
    """One kept line as it was read, checked. Raises `ValueError`."""
    if not isinstance(value, list) or len(value) != 6:
        raise ValueError("a line of it is not a kept line")
    text, peer, received_at, size, transport, receiver_id = value
    if not all(isinstance(item, str) for item in (text, peer, transport, receiver_id)) \
            or isinstance(received_at, bool) or not isinstance(received_at, (int, float)) \
            or not math.isfinite(received_at) \
            or isinstance(size, bool) or not isinstance(size, int) or size < 0:
        raise ValueError("a line of it is not a kept line")
    return (text, peer, float(received_at), size, transport, receiver_id)


class Spool(object):
    """The folder of kept lines of one data directory. `folder` is None when there is
    no data directory: nothing can be kept then, and nothing is found."""

    def __init__(self, folder: Optional[str]):
        self.folder = folder

    @classmethod
    def under(cls, data_dir: Any) -> "Spool":
        return cls(os.path.join(str(data_dir), FOLDER) if data_dir else None)

    def usable(self, ident: Any) -> bool:
        """Whether lines of this listener can be kept: there is a data directory, and
        the listener's id can be a file name."""
        return self.folder is not None and isinstance(ident, str) \
            and _NAME.fullmatch(ident) is not None

    def path(self, ident: str) -> str:
        return os.path.join(str(self.folder), ident + ENDING)

    # -- asking, which changes nothing -----------------------------------------------

    def idents(self) -> List[str]:
        """The listeners that have a file of kept lines, in the order of their ids."""
        return sorted(name[:-len(ENDING)] for name in self._names()
                      if name.endswith(ENDING) and self.usable(name[:-len(ENDING)]))

    def aside(self) -> List[str]:
        """The names of the files that could not be read and were set aside."""
        return sorted(name for name in self._names() if ASIDE in name)

    def _names(self) -> List[str]:
        if self.folder is None:
            return []
        try:
            return os.listdir(self.folder)
        except OSError:
            return []

    def count(self, ident: str) -> int:
        """How many lines the file of a listener says it holds; 0 when there is none
        or its first line cannot be read. For showing: nothing is checked or moved."""
        if not self.usable(ident):
            return 0
        try:
            with open(self.path(ident), "rb") as handle:
                found = self._head(handle.readline(_CHUNK), ident)
        except (OSError, Unreadable):
            return 0
        return found[0]

    @staticmethod
    def _head(first: bytes, ident: str) -> Tuple[int, str]:
        """`(lines, sha256)` from the first line of a file. Raises `Unreadable`."""
        try:
            head = json.loads(first.decode("ascii"))
        except ValueError:
            raise Unreadable("its first line does not say what the file is")
        if not isinstance(head, dict) or MARK not in head:
            raise Unreadable("its first line does not say what the file is")
        if head.get(MARK) != FORMAT:
            raise Unreadable("it is in the format %r, and this build reads format %d"
                             % (head.get(MARK), FORMAT))
        if head.get("listener_id") != ident:
            raise Unreadable("it says it holds the lines of another listener")
        lines, digest = head.get("lines"), head.get("sha256")
        if isinstance(lines, bool) or not isinstance(lines, int) or lines < 0 \
                or not isinstance(digest, str):
            raise Unreadable("its first line does not say how many lines follow")
        return lines, digest

    # -- reading and writing, for the process that runs the listeners ----------------

    def read(self, ident: str) -> List[Line]:
        """The kept lines of a listener, oldest first; none when it has no file.
        Raises `Unreadable` for a file that is there and cannot be read as one."""
        if not self.usable(ident):
            return []
        try:
            with open(self.path(ident), "rb") as handle:
                if os.fstat(handle.fileno()).st_size > READ_MOST:
                    raise Unreadable("it is larger than a file of kept lines can be")
                first = handle.readline(_CHUNK)
                rest = handle.read()
        except FileNotFoundError:
            return []
        except OSError as err:
            raise Unreadable(err.strerror or str(err))
        expected, digest = self._head(first, ident)
        if hashlib.sha256(rest).hexdigest() != digest:
            raise Unreadable("what it holds is not what was written: the checksum in "
                             "its first line does not match")
        rows = rest.split(b"\n")
        if rows.pop() != b"" or len(rows) != expected:
            raise Unreadable("it holds %d lines and its first line says %d"
                             % (len(rows), expected))
        try:
            return [_line(json.loads(row.decode("ascii"))) for row in rows]
        except RecursionError:
            raise Unreadable("a line of it is not a kept line")
        except ValueError as err:
            raise Unreadable(str(err) if "kept line" in str(err)
                             else "a line of it is not a kept line")

    def write(self, ident: str, lines: Sequence[Line]) -> None:
        """Make the file of a listener hold exactly these lines; no file when there
        are none. Raises `OSError`, and then the file that was there is as it was."""
        path = self.path(ident)
        if not lines:
            try:
                os.remove(path)
            except FileNotFoundError:
                return
            self._settle()
            return
        os.makedirs(str(self.folder), exist_ok=True)
        body = b"".join(json.dumps(list(line), separators=(",", ":")).encode("ascii") + b"\n"
                        for line in lines)
        head = json.dumps({MARK: FORMAT, "listener_id": ident, "lines": len(lines),
                           "sha256": hashlib.sha256(body).hexdigest()})
        scratch = "%s.%d%s" % (path, os.getpid(), SCRATCH)
        try:
            with open(scratch, "wb") as handle:
                handle.write(head.encode("ascii") + b"\n")
                handle.write(body)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(scratch, path)
        except BaseException:
            try:
                os.remove(scratch)
            except OSError:
                pass
            raise
        self._settle()

    def _settle(self) -> None:
        """Have the folder itself on the disk, so that a name given or taken away
        survives a power loss. Not every system lets a folder be opened for that."""
        try:
            handle = os.open(str(self.folder), os.O_RDONLY)
        except OSError:
            return
        try:
            os.fsync(handle)
        except OSError:
            pass
        finally:
            os.close(handle)

    def set_aside(self, ident: str) -> Optional[str]:
        """Move a file that cannot be read out of the way, under a name nothing reads.
        Returns that name, or None when the file could not be moved: it stays where
        it is then, and the next lines that are kept for the listener replace it."""
        path = self.path(ident)
        for number in range(1, ASIDE_NAMES + 1):
            name = "%s%s%d" % (ident, ASIDE, number)
            target = os.path.join(str(self.folder), name)
            if os.path.lexists(target):
                continue
            try:
                os.rename(path, target)
            except OSError:
                break
            self._settle()
            return name
        return None

    def sweep(self) -> int:
        """Remove what a write that was killed left behind: files under the name a
        file has while it is written. Returns how many were removed. Never raises."""
        removed = 0
        for name in self._names():
            if name.endswith(SCRATCH):
                try:
                    os.remove(os.path.join(str(self.folder), name))
                    removed += 1
                except OSError:
                    pass
        return removed


__all__ = ["ASIDE", "ENDING", "FOLDER", "FORMAT", "Line", "READ_MOST", "Spool", "Unreadable",
           "fit"]
