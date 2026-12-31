"""Backup and restore of a data directory.

    manifest = backup("/var/lib/trailgrep", "/backups/trailgrep-2026-12-24.tar.gz")
    manifest = restore("/backups/trailgrep-2026-12-24.tar.gz", "/var/lib/trailgrep")
    problems = verify("/backups/trailgrep-2026-12-24.tar.gz")

A backup is one tar file (gzip unless its name ends in `.tar`) with `manifest.json` and
a copy of every SQLite database found in the data directory: `trailgrep.db`,
`connections.db`, `detect.db`, `reports.db` and any other. Each copy is made with
SQLite's online backup API, so it is a consistent snapshot of that database even while
the server is writing to it; a plain file copy is not. The copies are taken one after
another, a moment apart: stop the server first when they must all be from one instant.

A backup holds every database or it is not written. A database is recognised by its
first bytes, and a file that has the name of a database (`DATABASE_NAMES`,
`DATABASE_ENDINGS`) has to be one: a database whose header is damaged is not "another
file" that a backup may leave out. Whatever cannot be copied stops the backup, with its
name in the message. The data directory is listed again after the copies, so that a
database that appeared meanwhile is taken too. The file is read back and checked
(`verify`) before it gets its name, and a backup that is already under that name is
replaced only by one that holds every database it holds.

The manifest records the Trailgrep and SQLite versions, the schema version of the store,
the databases the data directory held (`databases_found`), and the size, SHA-256 and
integrity check of every database. `verify` and `restore` hold the file to all of it:
the databases the manifest names, the ones the data directory held and the ones in the
file have to be the same. Restore also refuses a backup whose schema is newer than this
build knows (upgrade Trailgrep first) and refuses to write into a data directory that
holds anything, unless `force` is given; then what it replaces is moved into
`replaced-<time>/` inside the data directory, not deleted.

The manifest also records the prefix the deployment puts before its index names in the
engine (`TRAILGREP_ENGINE_INDEX_PREFIX`). The events are not in the backup: they stay in the
engine under that prefix. A restore where the environment says another prefix would give
a server that knows its indexes by name and finds none of their events, so it is refused
unless `force` is given, and then the result says that the prefixes differ.

Never in a backup: the secret key (`TRAILGREP_SECRET_KEY` lives in the environment, and the
manifest holds no environment), and files that are not SQLite databases (lookup table
files, collected objects, demo logs). The manifest counts those under `not_included`.
"""

import hashlib
import io
import json
import os
import shutil
import sqlite3
import stat
import tarfile
import tempfile
import time
import zlib
from typing import Any, Callable, Dict, List, Optional, Tuple

__all__ = ["BackupError", "backup", "restore", "verify", "check", "read_manifest",
           "find_databases",
           "current_index_prefix", "prefix_difference", "FORMAT", "MANIFEST_NAME",
           "STORE_FILE", "PREFIX_KEY", "FOUND_KEY", "DATABASE_NAMES", "DATABASE_ENDINGS",
           "SETTLE_ROUNDS", "LEFTOVER_VARIABLE", "DEFAULT_LEFTOVER_SECONDS",
           "LEFTOVER_SECONDS"]

FORMAT = 1
MANIFEST_NAME = "manifest.json"
DATABASE_FOLDER = "databases"
STORE_FILE = "trailgrep.db"
#: The names Trailgrep gives its own databases: the store, the state of detection
#: (`trailgrep.detect.state.FILE_NAME`), the run log of reports, the state of connections
#: and the state of `trailgrep collect`. A file with one of these names, wherever it is
#: in the data directory, has to be a database the backup can copy.
DATABASE_NAMES = (STORE_FILE, "detect.db", "reports.db", "connections.db", "ingest.db")
#: What the name of a database file ends in. A file named so, wherever it is in the
#: data directory, has to be a database as well. Trailgrep itself gives no other file
#: such a name.
DATABASE_ENDINGS = (".db", ".sqlite", ".sqlite3")
#: The manifest key that holds the databases the data directory held when the backup was
#: made. Backups made before it was recorded do not have it.
FOUND_KEY = "databases_found"
#: How many times `backup` lists the data directory again after its copies, to take a
#: database that appeared meanwhile, before it gives up on a directory that keeps
#: getting new ones.
SETTLE_ROUNDS = 5
_MAGIC = b"SQLite format 3\x00"
#: How much of the start of a file says whether it is a SQLite database, or was one.
_START_BYTES = 24
#: What follows the first sixteen bytes in the header of every SQLite database: the size
#: of a page in two bytes (a power of two, or 1 for 65536), the two format versions (1
#: or 2 each), one byte of reserved space, and three payload fractions that are always
#: 64, 32 and 32. A file that has these, and not the sixteen bytes before them, is a
#: database whose start was overwritten.
_PAGE_SIZE_AT = 16
_PAGE_SIZE_LEAST = 512
_PAGE_SIZE_MOST = 32768
_PAGE_SIZE_OF_65536 = 1
_VERSIONS_AT = 18
_FORMAT_VERSIONS = (1, 2)
_FRACTIONS_AT = 21
_PAYLOAD_FRACTIONS = bytes((64, 32, 32))
_SIDE_FILES = ("-wal", "-shm", "-journal")
_WORK_PREFIX = ".trailgrep-backup-"
_VERIFY_PREFIX = ".trailgrep-verify-"
_RESTORE_PREFIX = ".trailgrep-restore-"
#: The folder in the data directory that holds what a forced restore replaced:
#: `replaced-<time>`, to the second.
_ASIDE_PREFIX = "replaced-"
#: How many names a forced restore tries for that folder within one second:
#: `replaced-<time>`, then `replaced-<time>-2` and so on. It never takes a folder that
#: is there: that one holds what an earlier restore replaced.
_ASIDE_NAMES = 1000
#: Seconds after which the work folder of a backup that was killed part way (it is
#: beside the backup file, and holds copies of the databases) is removed by the next
#: backup into that folder. A backup that is still running touches its folder much more
#: often than this.
LEFTOVER_VARIABLE = "TRAILGREP_BACKUP_LEFTOVER_SECONDS"
DEFAULT_LEFTOVER_SECONDS = 86400.0
_LEFTOVER_LEAST = 60.0
_LEFTOVER_MOST = 30 * 86400.0


def _leftover_seconds() -> float:
    """`TRAILGREP_BACKUP_LEFTOVER_SECONDS`, read once when the program starts: from a
    minute to thirty days; the default when it is not set or is no number."""
    text = os.environ.get(LEFTOVER_VARIABLE, "").strip()
    try:
        found = float(text) if text else DEFAULT_LEFTOVER_SECONDS
    except ValueError:
        found = DEFAULT_LEFTOVER_SECONDS
    if found != found:
        found = DEFAULT_LEFTOVER_SECONDS
    return max(_LEFTOVER_LEAST, min(found, _LEFTOVER_MOST))


LEFTOVER_SECONDS = _leftover_seconds()  # type: float
#: Folders whose databases are no state of the server: what a restore replaced, and the
#: work folders of this module. A backup may be written into the data directory itself,
#: and the copies it has made there are not databases to copy again.
_SKIP_FOLDERS = (_ASIDE_PREFIX, _WORK_PREFIX, _VERIFY_PREFIX, _RESTORE_PREFIX)
#: The folder a file system keeps for itself at the top of a volume. Only root reads it,
#: and a data directory that is a volume has one.
_SYSTEM_FOLDERS = ("lost+found",)
_CHUNK = 1024 * 1024
MAX_MANIFEST_BYTES = 4 * 1024 * 1024
#: The manifest key that holds the deployment's index prefix in the engine. Backups made
#: before the prefix could be set do not have it; they were all made with the default.
PREFIX_KEY = "engine_index_prefix"
PREFIX_VARIABLE = "TRAILGREP_ENGINE_INDEX_PREFIX"


class BackupError(Exception):
    """The backup or the restore cannot be done. The message says why and what to do."""


def current_index_prefix() -> str:
    """The prefix this process puts before its index names in the engine. Raises
    `BackupError`, in the variable's own words, when the environment holds a malformed
    one: a backup must not record a prefix the server could not have run with."""
    try:
        from trailgrep import engine
    except ValueError as err:
        raise BackupError("%s Correct %s, or unset it for the default, then run this "
                          "again." % (err, PREFIX_VARIABLE))
    return str(engine.INDEX_PREFIX)


def prefix_difference(manifest: Dict[str, Any], index_prefix: Optional[str] = None
                      ) -> Optional[Dict[str, str]]:
    """`{"backup": prefix, "here": prefix}` when the backup was made by a deployment
    with another index prefix than this process has, else None. A manifest without the
    prefix says nothing, and nothing is compared."""
    stated = manifest.get(PREFIX_KEY)
    if not isinstance(stated, str) or not stated:
        return None
    here = current_index_prefix() if index_prefix is None else str(index_prefix)
    return None if stated == here else {"backup": stated, "here": here}


def _stamp(now: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))


def _start_of(path: str) -> bytes:
    """The first bytes of a file. An `OSError` when they cannot be read: then nobody can
    say what the file is."""
    with open(path, "rb") as handle:
        return handle.read(_START_BYTES)


def _is_sqlite(path: str) -> bool:
    """Whether the file starts as a SQLite database does. An `OSError` when its first
    bytes cannot be read: then nobody can say."""
    return _start_of(path)[:len(_MAGIC)] == _MAGIC


def _was_sqlite(start: bytes) -> bool:
    """Whether these first bytes are what is left of the header of a SQLite database
    whose first sixteen bytes were overwritten."""
    if len(start) < _START_BYTES or start[:len(_MAGIC)] == _MAGIC:
        return False
    page = int.from_bytes(start[_PAGE_SIZE_AT:_VERSIONS_AT], "big")
    sized = page == _PAGE_SIZE_OF_65536 or (
        _PAGE_SIZE_LEAST <= page <= _PAGE_SIZE_MOST and page & (page - 1) == 0)
    return sized and start[_VERSIONS_AT] in _FORMAT_VERSIONS \
        and start[_VERSIONS_AT + 1] in _FORMAT_VERSIONS \
        and start[_FRACTIONS_AT:_START_BYTES] == _PAYLOAD_FRACTIONS


def _why(err: OSError) -> str:
    return err.strerror or type(err).__name__


def _named_like_a_database(relative: str) -> bool:
    """Whether a file of the data directory has the name of a database, wherever it is:
    one of the names Trailgrep gives its own, or a name that ends as a database file's
    does."""
    name = relative.rsplit("/", 1)[-1]
    return name in DATABASE_NAMES or name.lower().endswith(DATABASE_ENDINGS)


def _aim(path: str) -> str:
    """Where a link points, as it is written in the link."""
    try:
        return os.readlink(path)
    except OSError:
        return "a place that cannot be read"


class _Listing(object):
    """What `_look` found in a data directory. Paths are relative to it, with `/`.

    databases:  the SQLite databases, in the order a backup takes them.
    other:      `{"files": n, "bytes": n}`, the files that are no databases.
    unreadable: `(path, reason)` of what could not be looked at; a folder has a `/`
                after its path.
    broken:     `(path, reason)` of what is a database by its name or by what is left of
                its header, and cannot be copied as one.
    by_header:  the paths in `broken` that are there for their header, not their name.
    """

    def __init__(self) -> None:
        self.databases = []  # type: List[str]
        self.other = {"files": 0, "bytes": 0}
        self.unreadable = []  # type: List[Tuple[str, str]]
        self.broken = []  # type: List[Tuple[str, str]]
        self.by_header = []  # type: List[str]


def _look(data_dir: str) -> _Listing:
    """Walk a data directory and say what is in it (`_Listing`).

    Links are followed: a database that was moved to another disk and linked back is
    opened by the server through the link, so it is a database of the directory, under
    the name the link has. A linked folder is walked like any other. Only a folder that
    leads back to one this walk is inside of is not entered again: all it holds is taken
    where it is. A link whose target is not there, or cannot be reached, is something
    that could not be looked at.
    """
    out = _Listing()
    try:
        top = os.stat(data_dir)
    except FileNotFoundError:
        return out
    except OSError as err:
        out.unreadable.append(("./", _why(err)))
        return out
    #: (relative folder, the real folders from the data directory down to it)
    pending = [("", ((top.st_dev, top.st_ino),))]  # type: List[Tuple[str, Tuple[Any, ...]]]
    while pending:
        inside, above = pending.pop()
        folder = os.path.join(data_dir, *inside.split("/")) if inside else data_dir
        try:
            with os.scandir(folder) as listing:
                names = sorted(entry.name for entry in listing)
        except FileNotFoundError:
            continue
        except OSError as err:
            out.unreadable.append(((inside or ".") + "/", _why(err)))
            continue
        deeper = []  # type: List[Tuple[str, Tuple[Any, ...]]]
        for name in names:
            path = os.path.join(folder, name)
            relative = "%s/%s" % (inside, name) if inside else name
            try:
                info = os.lstat(path)
                if stat.S_ISLNK(info.st_mode):
                    info = os.stat(path)
            except FileNotFoundError:
                if os.path.islink(path):
                    # A disk that is not mounted looks like this. What the link led to
                    # may have been a database, or a folder with one.
                    out.unreadable.append((relative, "a link to %s, which is not there"
                                           % _aim(path)))
                continue
            except OSError as err:
                out.unreadable.append((relative, _why(err)))
                continue
            if stat.S_ISDIR(info.st_mode):
                if name.startswith(_SKIP_FOLDERS) or name in _SYSTEM_FOLDERS:
                    continue
                identity = (info.st_dev, info.st_ino)
                if info.st_ino and identity in above:
                    continue
                if name in DATABASE_NAMES:
                    out.broken.append((relative, "it is a folder"))
                    continue
                deeper.append((relative, above + (identity,)))
                continue
            if not stat.S_ISREG(info.st_mode):
                # A socket, a pipe or a device: nothing a backup may open and wait for.
                if _named_like_a_database(relative):
                    out.broken.append((relative, "it is not a regular file"))
                continue
            side = [end for end in _SIDE_FILES if name.endswith(end)]
            if side:
                if os.path.isfile(path[:-len(side[0])]):
                    continue
                owner = relative[:-len(side[0])]
                if _named_like_a_database(owner):
                    out.broken.append((relative, "%s, the database it belongs to, is "
                                                 "not there" % owner))
                    continue
            try:
                start = _start_of(path)
            except FileNotFoundError:
                continue
            except OSError as err:
                out.unreadable.append((relative, _why(err)))
                continue
            if start[:len(_MAGIC)] == _MAGIC:
                out.databases.append(relative)
            elif not side and _named_like_a_database(relative):
                out.broken.append((relative, "it is empty" if not start else
                                   "it does not start as a SQLite database does"))
            elif _was_sqlite(start):
                out.broken.append((relative, "its first bytes were overwritten, and what "
                                             "follows them is the header of a SQLite "
                                             "database"))
                out.by_header.append(relative)
            else:
                out.other["files"] += 1
                out.other["bytes"] += info.st_size
        pending.extend(reversed(deeper))
    out.unreadable.sort()
    out.broken.sort()
    return out


def find_databases(data_dir: str, unreadable: Optional[List[str]] = None,
                   broken: Optional[List[str]] = None
                   ) -> Tuple[List[str], Dict[str, int]]:
    """`(relative paths of the SQLite databases, what else is there)`.

    A database is recognised by its first bytes. Links are followed (`_look`), and the
    `-wal`, `-shm` and `-journal` files of a database belong to it and are neither
    databases nor "something else". The second value counts the other files:
    `{"files": n, "bytes": n}`.

    A file that has the name of a database (`DATABASE_NAMES`, `DATABASE_ENDINGS`),
    wherever it is, and does not start as one is a database that is damaged, or was
    emptied, and not a file to pass over. So is a file of any name that has the rest of
    a database's header after first bytes that were overwritten, a `-wal`, `-shm` or
    `-journal` file whose database is not there, and a folder, a pipe or a socket that
    has such a name. Each is added to `broken` as `path (reason)` and is not counted
    with the other files; `backup` gives the list and refuses to write a backup that
    would leave one out. A caller that gives no list gets such a file counted with the
    other files, as before.

    A file whose first bytes cannot be read may be a database, and a folder that cannot
    be listed may hold one. So may a link whose target is not there. Each is added to
    `unreadable` as `path (reason)`, a folder with a `/` after its path, and is not
    counted with the other files; `backup` gives the list and refuses to write a backup
    that would leave one out. A caller that gives no list gets such a file counted with
    the other files, as before. A file or a folder that is gone since its folder was
    listed is nothing to back up and is passed over.
    """
    seen = _look(data_dir)
    other = dict(seen.other)
    for given, entries in ((unreadable, seen.unreadable), (broken, seen.broken)):
        if given is not None:
            given.extend("%s (%s)" % entry for entry in entries)
            given.sort()
            continue
        for relative, _ in entries:
            if relative.endswith("/"):
                continue
            other["files"] += 1
            try:
                other["bytes"] += os.path.getsize(os.path.join(data_dir, *relative.split("/")))
            except OSError:
                pass
    return seen.databases, other


def _sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(_CHUNK)
            if not chunk:
                return digest.hexdigest()
            digest.update(chunk)


def _schema_versions(path: str) -> Tuple[Optional[int], int, str]:
    """`(the store's schema version or None, PRAGMA user_version, integrity)` of a
    database file."""
    conn = sqlite3.connect("file:%s?mode=ro" % _uri(path), uri=True, timeout=30.0)
    try:
        version = None
        row = conn.execute("SELECT name FROM sqlite_master WHERE type='table' "
                           "AND name='schema_version'").fetchone()
        if row is not None:
            try:
                version = int(conn.execute(
                    "SELECT COALESCE(MAX(version), 0) FROM schema_version").fetchone()[0])
            except (sqlite3.Error, TypeError, ValueError):
                version = None
        user_version = int(conn.execute("PRAGMA user_version").fetchone()[0])
        integrity = str(conn.execute("PRAGMA integrity_check").fetchone()[0])
        return version, user_version, integrity
    finally:
        conn.close()


def _uri(path: str) -> str:
    import urllib.parse
    return urllib.parse.quote(os.path.abspath(path))


def _snapshot(source: str, target: str) -> None:
    """Copy one database with SQLite's online backup API."""
    src = sqlite3.connect("file:%s?mode=ro" % _uri(source), uri=True, timeout=30.0)
    try:
        dst = sqlite3.connect(target, timeout=30.0)
        try:
            src.backup(dst)
            # One plain file: a copy in WAL mode would leave `-wal` and `-shm` beside it.
            dst.execute("PRAGMA journal_mode = DELETE")
        finally:
            dst.close()
    finally:
        src.close()


def known_schema_version() -> int:
    """The newest store schema this build of Trailgrep can open."""
    from trailgrep.store.schema import MIGRATIONS
    return max([step.version for step in MIGRATIONS] or [0])


def _mode(target: str) -> str:
    return "w" if target.endswith(".tar") else "w:gz"


def _survey(data_dir: str) -> Tuple[List[str], Dict[str, int]]:
    """`find_databases` for a backup: raises `BackupError` for whatever a backup would
    leave out without a word, a file or folder that cannot be looked at and a file that
    is a database by its name or its header and cannot be copied as one."""
    seen = _look(data_dir)
    blocked = ["%s (%s)" % entry for entry in seen.unreadable]
    broken = ["%s (%s)" % entry for entry in seen.broken]
    if blocked:
        # Left out, such a file would be missing from a backup that verifies.
        raise BackupError(
            "%s in %s cannot be read: %s. A backup cannot tell whether %s a database, "
            "and would leave %s out. Nothing was written. Make %s readable to the user "
            "that runs the backup, or move %s out of the data directory, then run this "
            "again." % (("This", data_dir, blocked[0], "it is or holds", "it", "it", "it")
                        if len(blocked) == 1 else
                        ("These", data_dir, ", ".join(blocked), "they are or hold", "them",
                         "them", "them")))
    if broken:
        # A damaged database is not "another file": left out, the backup would verify
        # without it and take the place of the last backup that has it.
        one = len(broken) == 1
        if seen.by_header:
            told = ("is" if one else "are", "a database" if one else "databases",
                    " by %s or by what is left of %s" % (
                        ("its name", "its header") if one else ("their names",
                                                                "their headers")))
        else:
            told = ("has" if one else "have", "the name of a database", "")
        raise BackupError(
            "%s in %s %s %s%s and cannot be copied as one: %s. A "
            "backup would leave %s out. Nothing was written. If %s, stop the server and "
            "restore the data directory from the last backup that passes `trailgrep "
            "restore --check`. If %s something else, move %s out of the data directory. "
            "Then run this again."
            % (("This file", data_dir) + told + (broken[0], "it", "it is a damaged database",
                                                 "it is", "it") if one else
               ("These files", data_dir) + told + (", ".join(broken), "them",
                                                   "they are damaged databases",
                                                   "they are", "them")))
    return seen.databases, dict(seen.other)


def _earlier_databases(target: str) -> List[str]:
    """The databases the backup that is under the name `target` now holds, by its
    manifest. None when that file is not a backup that can be read: there is nothing a
    new backup could lose by taking its place."""
    try:
        manifest = read_manifest(target)
    except (BackupError, OSError, tarfile.TarError, EOFError, zlib.error):
        return []
    return [str(entry["path"]) for entry in manifest["databases"]]


def _remove(path: str) -> None:
    """Remove a file this module made, with what SQLite may have put beside it: a
    journal left by a copy that failed would be replayed into the next copy of that
    name."""
    for suffix in ("",) + _SIDE_FILES:
        try:
            os.unlink(path + suffix)
        except OSError:
            pass


def _clear_leftovers(folder: str, now: float) -> None:
    """Remove the work folders that backups left in `folder` when they were killed part
    way. A folder is only taken when nothing was put into it for `LEFTOVER_SECONDS`: a
    backup that is running has put something into its folder much later than that."""
    try:
        names = os.listdir(folder)
    except OSError:
        return
    for name in names:
        path = os.path.join(folder, name)
        if not name.startswith(_WORK_PREFIX) or os.path.islink(path) \
                or not os.path.isdir(path):
            continue
        try:
            newest = os.lstat(path).st_mtime
            for inner, folders, files in os.walk(path):
                for entry in folders + files:
                    newest = max(newest, os.lstat(os.path.join(inner, entry)).st_mtime)
        except OSError:
            continue
        if now - newest > LEFTOVER_SECONDS:
            _discard(path)


def backup(data_dir: str, target: str, now: Optional[float] = None, force: bool = False,
           version: Optional[str] = None, index_prefix: Optional[str] = None,
           verify_copy: bool = False) -> Dict[str, Any]:
    """Write a backup of `data_dir` to the file `target` and return its manifest.

    Raises `BackupError`, with nothing written and whatever is under the name `target`
    left as it was, when the data directory holds no store, when a file or a folder in
    it cannot be read (it may be or hold a database), when a file has the name of a
    database and is not one (`find_databases`), when a database cannot be copied or its
    copy fails the integrity check, when databases keep appearing while the copies are
    made, when `target` exists (unless `force`) or cannot be written, when the backup
    that is under that name holds a database this one would not, and when the file that
    was written does not pass `verify`. The file gets its name only when it is complete,
    was read back and is on the disk. `index_prefix` is the deployment's prefix in the
    engine; without it, this process's own. `verify_copy` is kept for callers that pass
    it: every backup is read back now.
    """
    data_dir = os.path.abspath(data_dir)
    target = os.path.abspath(target)
    prefix = current_index_prefix() if index_prefix is None else str(index_prefix)
    if not os.path.isdir(data_dir):
        raise BackupError("The data directory %s does not exist. Name the folder that "
                          "holds trailgrep.db with --data-dir." % data_dir)
    if os.path.isdir(target):
        raise BackupError("%s is a folder. Name the backup file to write, for example "
                          "%s." % (target, os.path.join(target, "trailgrep-backup.tar.gz")))
    if os.path.exists(target) and not force:
        raise BackupError("%s exists already. Choose another name, or pass --force to "
                          "replace it." % target)
    names, other = _survey(data_dir)
    if STORE_FILE not in names:
        raise BackupError("%s holds no %s, so there is nothing to back up. Is this the "
                          "data directory of a Trailgrep server?" % (data_dir, STORE_FILE))
    moment = time.time() if now is None else float(now)
    if version is None:
        from .app import VERSION as version  # noqa: N811
    folder = os.path.dirname(target) or "."
    if not os.path.isdir(folder):
        raise BackupError("The folder %s does not exist. Create it first." % folder)
    held_before = _earlier_databases(target) if os.path.exists(target) else []
    _clear_leftovers(folder, time.time())
    entries = {}  # type: Dict[str, Dict[str, Any]]
    copies = []  # type: List[Tuple[str, str]]
    work = tempfile.mkdtemp(prefix=_WORK_PREFIX, dir=folder)
    partial = os.path.join(work, "backup.partial")
    try:
        for _ in range(SETTLE_ROUNDS):
            for name in names:
                if name in entries:
                    continue
                source = os.path.join(data_dir, *name.split("/"))
                copy = os.path.join(work, "db-%d" % len(copies))
                _remove(copy)
                try:
                    _snapshot(source, copy)
                    schema, user_version, integrity = _schema_versions(copy)
                except sqlite3.Error as err:
                    if not os.path.lexists(source):
                        # It went since the directory was listed. The next look at the
                        # directory says whether it is a database of it any more.
                        continue
                    raise BackupError("The database %s could not be copied: %s. Nothing was "
                                      "written." % (name, err))
                if integrity != "ok":
                    raise BackupError("The copy of %s fails SQLite's integrity check (%s). "
                                      "Nothing was written. Check the disk, then run: sqlite3 "
                                      "%s \"PRAGMA integrity_check;\""
                                      % (name, integrity[:200], os.path.join(data_dir, name)))
                entries[name] = {"path": name, "bytes": os.path.getsize(copy),
                                 "sha256": _sha256(copy), "schema_version": schema,
                                 "user_version": user_version, "integrity": integrity}
                copies.append((name, copy))
            # What is there now decides what the backup has to hold: a database that
            # appeared while the others were copied is one of them.
            names, other = _survey(data_dir)
            late = [name for name in names if name not in entries]
            if not late:
                break
        else:
            raise BackupError(
                "Databases keep appearing in %s while it is backed up (now: %s), so a "
                "backup of all of them could not be made in %d passes. Nothing was "
                "written. Stop the server, or whatever makes them, then run this again."
                % (data_dir, ", ".join(late), SETTLE_ROUNDS))
        if STORE_FILE not in entries:
            raise BackupError("%s was in %s when the backup began and is gone now. Nothing "
                              "was written." % (STORE_FILE, data_dir))
        lost = [name for name in held_before if name not in entries]
        if lost:
            # Without this, the last backup that holds a database is replaced by the
            # first one that does not: a database that was removed, renamed, or damaged
            # in a way its name does not show.
            raise BackupError(
                "The backup that is at %s holds %s, and %s holds no such database now. "
                "This backup would take the place of the last one that has %s. Nothing "
                "was written, and the backup at %s is as it was. If %s removed on "
                "purpose, move the earlier backup to another name, or write this one to "
                "another file. If not, stop the server and restore from the earlier "
                "backup." % (target, ", ".join(lost), data_dir,
                             "it" if len(lost) == 1 else "them", target,
                             "it was" if len(lost) == 1 else "they were"))
        manifest = {
            "format": FORMAT, "product": "trailgrep", "created_at": _stamp(moment),
            "trailgrep_version": version, "sqlite_version": sqlite3.sqlite_version,
            "store_schema_version": entries[STORE_FILE]["schema_version"],
            "known_store_schema_version": known_schema_version(),
            "databases": [entries[name] for name, _ in copies],
            # Said from the listing, not from what was copied: `verify` compares the two.
            FOUND_KEY: sorted(set(names) | set(entries)),
            "not_included": other,
            PREFIX_KEY: prefix,
            "secret_key": "not included: keep TRAILGREP_SECRET_KEY somewhere else; without "
                          "it the saved credentials in this backup cannot be read",
        }
        text = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")
        with tarfile.open(partial, _mode(target)) as archive:
            info = tarfile.TarInfo(MANIFEST_NAME)
            info.size, info.mtime, info.mode = len(text), int(moment), 0o600
            archive.addfile(info, io.BytesIO(text))
            for name, copy in copies:
                info = tarfile.TarInfo("%s/%s" % (DATABASE_FOLDER, name))
                info.size, info.mtime, info.mode = os.path.getsize(copy), int(moment), 0o600
                with open(copy, "rb") as handle:
                    archive.addfile(info, handle)
        os.chmod(partial, 0o600)
        for _, copy in copies:
            _remove(copy)       # the file holds them now; the check below needs the room
        # Read the file back before it gets its name and takes the place of an earlier
        # backup. Its format is detected from the contents, not the suffix.
        try:
            problems = verify(partial)
        except (tarfile.TarError, EOFError, zlib.error) as err:
            raise BackupError("The backup that was written cannot be read back: %s. "
                              "Nothing was replaced." % err) from err
        if problems:
            raise BackupError("The backup that was written does not pass its check: %s. "
                              "Nothing was replaced." % problems[0])
        with open(partial, "r+b") as handle:
            os.fsync(handle.fileno())
        os.replace(partial, target)
        _sync_folder(folder)
        return manifest
    except OSError as err:
        raise BackupError("The backup could not be written to %s: %s." % (
            target, err.strerror or err))
    finally:
        _discard(work)


def _sync_folder(folder: str) -> None:
    """Have the folder itself written to disk, so that the file is still there under
    its new name after the machine lost power. Nothing happens where the file system
    cannot do that for a folder: the file is in its place either way."""
    if not hasattr(os, "O_DIRECTORY"):
        return
    try:
        descriptor = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    except OSError:
        return
    try:
        os.fsync(descriptor)
    except OSError:
        pass
    finally:
        os.close(descriptor)


def _discard(work: str) -> None:
    """Remove a work folder this module made, with what it put there."""
    shutil.rmtree(work, ignore_errors=True)


def _open(target: str) -> Any:
    if not os.path.isfile(target):
        raise BackupError("There is no backup file at %s." % target)
    try:
        return tarfile.open(target, "r:*")
    except (tarfile.TarError, OSError, EOFError) as err:
        raise BackupError("%s is not a Trailgrep backup: it cannot be read as a tar file "
                          "(%s)." % (target, err))


def _manifest_of(archive: Any, target: str) -> Dict[str, Any]:
    try:
        member = archive.getmember(MANIFEST_NAME)
    except KeyError:
        raise BackupError("%s is not a Trailgrep backup: it has no %s." % (target, MANIFEST_NAME))
    if not member.isfile() or member.size > MAX_MANIFEST_BYTES:
        raise BackupError("%s is not a Trailgrep backup: its manifest is not usable." % target)
    try:
        manifest = json.loads(archive.extractfile(member).read().decode("utf-8"))
    except (ValueError, UnicodeDecodeError, AttributeError):
        raise BackupError("%s is not a Trailgrep backup: its manifest is not JSON." % target)
    if not isinstance(manifest, dict) or manifest.get("product") != "trailgrep" \
            or not isinstance(manifest.get("databases"), list):
        raise BackupError("%s is not a Trailgrep backup: its manifest has another shape."
                          % target)
    if not isinstance(manifest.get("format"), int) or manifest["format"] > FORMAT:
        raise BackupError("%s was written by a newer Trailgrep (backup format %s; this build "
                          "reads format %d). Upgrade Trailgrep, then restore."
                          % (target, manifest.get("format"), FORMAT))
    for entry in manifest["databases"]:
        if not isinstance(entry, dict) or not _safe_name(entry.get("path")):
            raise BackupError("%s names a database with an unsafe path (%r). It was not "
                              "restored." % (target, (entry or {}).get("path")
                                             if isinstance(entry, dict) else entry))
    return manifest


def _safe_name(name: Any) -> bool:
    """True for a relative path that stays inside the folder it is joined to."""
    if not isinstance(name, str) or not name or name.startswith(("/", "\\")) \
            or "\x00" in name or "\\" in name or ":" in name:
        return False
    parts = name.split("/")
    return all(part not in ("", ".", "..") for part in parts)


def read_manifest(target: str) -> Dict[str, Any]:
    """The manifest of a backup file. Raises `BackupError` for a file that is not one."""
    with _open(target) as archive:
        return _manifest_of(archive, target)


def _extract(archive: Any, entry: Dict[str, Any], to: str, target: str) -> None:
    """Write one database of the backup to `to` and check its size and SHA-256."""
    name = "%s/%s" % (DATABASE_FOLDER, entry["path"])
    try:
        member = archive.getmember(name)
    except KeyError:
        raise BackupError("%s is damaged: the manifest names %s but the file is not in "
                          "the backup." % (target, entry["path"]))
    if not member.isfile():
        raise BackupError("%s is damaged: %s is not a regular file." % (target, entry["path"]))
    digest = hashlib.sha256()
    size = 0
    source = archive.extractfile(member)
    with open(to, "wb") as handle:
        while True:
            chunk = source.read(_CHUNK)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
            handle.write(chunk)
    if size != entry.get("bytes") or digest.hexdigest() != entry.get("sha256"):
        raise BackupError("%s is damaged: %s does not match its checksum in the manifest. "
                          "Nothing was restored. Use another copy of the backup."
                          % (target, entry["path"]))


def _disagreements(archive: Any, manifest: Dict[str, Any]) -> List[str]:
    """Where a backup does not agree with itself: the databases its manifest names,
    the ones the manifest says the data directory held (`FOUND_KEY`, when it is there)
    and the ones in the file have to be the same, each once. A database the manifest
    names and the file lacks is not said here: reading it says so (`_extract`)."""
    out = []  # type: List[str]
    stated = [str(entry["path"]) for entry in manifest["databases"]]
    for name in sorted(set(name for name in stated if stated.count(name) > 1)):
        out.append("the manifest names %s more than once" % name)
    found = manifest.get(FOUND_KEY)
    if found is not None:
        if not isinstance(found, list) or not all(isinstance(name, str) for name in found):
            out.append("the manifest's list of the databases the data directory held "
                       "(%s) is not a list of names" % FOUND_KEY)
        else:
            for name in sorted(set(found) - set(stated)):
                out.append("the data directory held %s when the backup was made, and the "
                           "backup does not hold it" % name)
            for name in sorted(set(stated) - set(found)):
                out.append("the backup holds %s, which is not among the databases the "
                           "manifest says the data directory held" % name)
    prefix = DATABASE_FOLDER + "/"
    inside = [member.name[len(prefix):] for member in archive.getmembers()
              if member.name.startswith(prefix) and not member.isdir()]
    for name in sorted(set(inside)):
        if inside.count(name) > 1:
            out.append("the backup holds %s more than once" % name)
        if name not in stated:
            out.append("the backup holds %s, which its manifest does not name" % name)
    return out


def _scratch_for(target: str) -> Optional[str]:
    """Where `verify` unpacks a backup: beside the file when the file is in a work
    folder of `backup`, which checks what it wrote before it gives it its name and has
    room there for the databases; else wherever temporary files go."""
    folder = os.path.dirname(os.path.abspath(target))
    return folder if os.path.basename(folder).startswith(_WORK_PREFIX) else None


def _refusals(manifest: Dict[str, Any], target: str, known: Optional[int],
              checking: bool = False) -> List[str]:
    """Why no data directory can be restored from a backup with this manifest: it names
    no database, it holds no store, or, with `known` given, its store schema is newer
    than the `known` one. `restore` raises the first of these and `check` reports them
    all, so that the two cannot say different things about one file."""
    out = []  # type: List[str]
    stated = [entry["path"] for entry in manifest["databases"]]
    if not stated:
        out.append("%s holds no database, so there is nothing to restore." % target)
    elif STORE_FILE not in stated:
        out.append("%s holds no %s, the store of a server, so it is not a whole backup%s."
                   % (target, STORE_FILE, "" if checking else ". Nothing was restored"))
    version = manifest.get("store_schema_version")
    if known is not None and isinstance(version, int) and version > known:
        out.append(_newer_text(target, version, known, checking))
    return out


def _problems(target: str, known: Optional[int]) -> List[str]:
    """What is wrong with a backup file, each problem once: `verify` without `known`,
    `check` with it."""
    problems = []  # type: List[str]
    with _open(target) as archive:
        manifest = _manifest_of(archive, target)
        problems.extend(_disagreements(archive, manifest))
        problems.extend(_refusals(manifest, target, known, checking=True))
        work = tempfile.mkdtemp(prefix=_VERIFY_PREFIX, dir=_scratch_for(target))
        try:
            for position, entry in enumerate(manifest["databases"]):
                copy = os.path.join(work, "db-%d" % position)
                try:
                    _extract(archive, entry, copy, target)
                    schema, _, integrity = _schema_versions(copy)
                    if integrity != "ok":
                        problems.append("%s fails SQLite's integrity check: %s"
                                        % (entry["path"], integrity[:200]))
                    elif known is not None and entry["path"] == STORE_FILE \
                            and isinstance(schema, int) and schema > known:
                        # Read from the database, as `restore` does: a manifest can be
                        # edited to say less.
                        newer = _newer_text(target, schema, known, True)
                        if newer not in problems:
                            problems.append(newer)
                    elif known is not None and entry["path"] == STORE_FILE:
                        # Opened as `restore` opens it, to make it ready for its place.
                        from . import restoreaccess
                        closed = restoreaccess.unopenable(copy)
                        if closed is not None:
                            problems.append(
                                "%s holds a store that this build of Trailgrep cannot "
                                "open: %s. A restore with this build refuses it."
                                % (target, closed))
                except BackupError as err:
                    problems.append(str(err))
                except sqlite3.Error as err:
                    problems.append("%s cannot be opened as a database: %s"
                                    % (entry["path"], err))
                finally:
                    _remove(copy)       # one database's worth of room, not all of them
        finally:
            _discard(work)
    return problems


def verify(target: str) -> List[str]:
    """Problems of a backup file: an empty list when it holds the store, when the
    databases its manifest names, the ones the data directory held and the ones in the
    file are the same, and when every one of them matches its checksum and passes
    SQLite's integrity check. It says nothing about the build that reads the file: a
    backup of a newer Trailgrep is whole, and `check` says that this build cannot
    restore it."""
    return _problems(target, None)


def check(target: str, known_version: Optional[Callable[[], int]] = None) -> List[str]:
    """Why `restore` would refuse the backup file, whatever the data directory: the
    problems `verify` finds, a store schema newer than this build knows, by the
    manifest or by the database in the file, and a store this build cannot open. An
    empty list is a file that `restore` takes into an empty data directory, under the
    index prefix it was made with."""
    return _problems(target, (known_version or known_schema_version)())


def restore(target: str, data_dir: str, force: bool = False, now: Optional[float] = None,
            known_version: Optional[Callable[[], int]] = None,
            index_prefix: Optional[str] = None, by: Optional[str] = None,
            credentials_as_of_backup: bool = False) -> Dict[str, Any]:
    """Put the databases of the backup `target` into `data_dir`; returns the manifest
    with `restored` (the paths written), `replaced_into` (where what was there went, or
    None), `set_aside` (the paths that went there), `not_in_backup` (those of them the
    backup holds no database for), `index_prefix_differs` (`prefix_difference`, or
    None), `note` (the note left in the restored store, or None) and `access` (what was
    done with the keys, users, roles and sessions of the backup, or None when the
    backup's `trailgrep.db` is not a store).

    The restored store is older than the events, the keys and the buffers around it, so
    it gets a note that says so before it gets its place (`trailgrep.server.restored`):
    when the restore ran, which backup it took, who ran it (`by`, as the caller says
    it; nothing here looks the account up) and which parts of the server have to
    compare the store with what happened since. The note is written into the copy of
    the store while it is still in the work folder, and the store is brought to the
    schema of this build for it, as its first start would. A server therefore never
    opens a restored store that has no note. A database under the store's name that is
    not a store gets none.

    The store of a backup also holds every key, user, role and session as they were
    when the backup was written. In the transaction of the note the copy is made ready
    in that matter (`trailgrep.server.restoreaccess`): what took access away since the
    backup, by the word of the store that is in the data directory now, stays taken
    away; every session is ended; the audit event `workspace.restored` is written.
    `credentials_as_of_backup` leaves the keys, users and roles as the backup has
    them. A store that cannot be made ready is not restored.

    With `force`, every database of the data directory is moved into a new
    `replaced-<time>` folder inside it, with its `-wal`, `-shm` and `-journal` files:
    the ones the backup replaces, and the ones it does not hold, which the restored
    server would otherwise open beside the restored ones. The folder is always a new
    one, so what an earlier restore set aside stays as it is.

    Raises `BackupError`, with the data directory untouched, when the backup is damaged
    or does not agree with itself (`_disagreements`), when its store schema is newer
    than this build knows or its store cannot be opened by this build, when another
    restore is at work in the data directory, and,
    unless `force` is given, when the data directory holds anything or the backup is
    from a deployment with another index prefix than this process has (`index_prefix`,
    default its own). With `force` it is also raised, and nothing is touched, when
    something in the data directory cannot be looked at or is on another file system
    (`_plan_aside`). Stop the server before restoring.
    """
    data_dir = os.path.abspath(data_dir)
    moment = time.time() if now is None else float(now)
    known = (known_version or known_schema_version)()
    with _open(target) as archive:
        manifest = _manifest_of(archive, target)
        wrong = _disagreements(archive, manifest)
        if wrong and manifest["databases"]:
            # A data directory restored from it would lack a database, or get one that
            # nothing vouches for.
            raise BackupError("%s is damaged: %s. Nothing was restored. Use another copy "
                              "of the backup." % (target, "; ".join(wrong)))
        for refusal in _refusals(manifest, target, known):
            raise BackupError(refusal)
        differs = prefix_difference(manifest, index_prefix)
        if differs is not None and not force:
            raise BackupError(
                "%s was made by a deployment whose indexes are named %s<name> in the "
                "engine, and this environment says %s (%s). A server restored this way "
                "would know its indexes and find none of their events, which stay in the "
                "engine under %s. Nothing was restored. Set %s=%s and restore again, or "
                "pass --force to restore under the other prefix anyway."
                % (target, differs["backup"], differs["here"], PREFIX_VARIABLE,
                   differs["backup"], PREFIX_VARIABLE, differs["backup"]))
        if os.path.exists(data_dir) and not os.path.isdir(data_dir):
            raise BackupError("%s is a file, not a folder. Name the data directory to "
                              "restore into." % data_dir)
        _occupied(data_dir, force)
        names = [str(entry["path"]) for entry in manifest["databases"]]
        try:
            os.makedirs(data_dir, exist_ok=True)
        except OSError as err:
            raise BackupError("The data directory %s cannot be written: %s."
                              % (data_dir, err.strerror or err))
        held = _hold(data_dir)
        try:
            # Looked at again, now that no other restore can be at work in it.
            aside = _plan_aside(data_dir, names) if _occupied(data_dir, force) else []
            try:
                work = tempfile.mkdtemp(prefix=_RESTORE_PREFIX, dir=data_dir)
            except OSError as err:
                raise BackupError("The data directory %s cannot be written: %s."
                                  % (data_dir, err.strerror or err))
            staged = []  # type: List[Tuple[str, str]]
            try:
                for position, entry in enumerate(manifest["databases"]):
                    copy = os.path.join(work, "db-%d" % position)
                    _extract(archive, entry, copy, target)
                    try:
                        schema, _, integrity = _schema_versions(copy)
                    except sqlite3.Error as err:
                        raise BackupError("%s is damaged: %s cannot be opened as a database "
                                          "(%s). Nothing was restored."
                                          % (target, entry["path"], err))
                    if integrity != "ok":
                        raise BackupError("%s is damaged: %s fails SQLite's integrity check. "
                                          "Nothing was restored." % (target, entry["path"]))
                    if entry["path"] == STORE_FILE and isinstance(schema, int) \
                            and schema > known:
                        raise _newer(target, schema, known)
                    staged.append((entry["path"], copy))
                # Before anything of the data directory is touched, and while the store
                # that is there can still be read where it is: a store that cannot take
                # its note, or cannot be made ready, is not restored.
                noted = access = None  # type: Optional[Dict[str, Any]]
                counts = {}  # type: Dict[str, int]
                for name, copy in staged:
                    if name == STORE_FILE:
                        noted, access = _leave_note(
                            copy, manifest, target, moment, by,
                            _inside(data_dir, STORE_FILE), credentials_as_of_backup,
                            counts)
                replaced_into, moved = _set_aside(data_dir, aside, moment)
                for name, copy in staged:
                    final = os.path.join(data_dir, *name.split("/"))
                    os.makedirs(os.path.dirname(final), exist_ok=True)
                    os.chmod(copy, 0o600)
                    os.replace(copy, final)
            except OSError as err:
                raise BackupError("The restore into %s failed part way: %s. The backup file "
                                  "is unchanged; fix the cause and restore again with --force."
                                  % (data_dir, err.strerror or err))
            finally:
                _discard(work)
        finally:
            _release(held)
    found = dict(manifest)
    found["restored"] = [name for name, _ in staged]
    found["replaced_into"] = replaced_into
    found["set_aside"] = moved
    found["not_in_backup"] = [name for name in moved if name not in names and not [
        end for end in _SIDE_FILES
        if name.endswith(end) and (name[:-len(end)] in names or name[:-len(end)] in moved)]]
    found["index_prefix_differs"] = differs
    found["note"] = noted
    found["access"] = access
    # Deletions the backup holds as pending: they wait for an administrator.
    found["waiting_deletions"] = counts.get("deletions", 0)
    return found


def _is_store(path: str) -> bool:
    """Whether a database is a metadata store: it has the table of the settings, which
    every store has had since its first schema version, and the list of its versions."""
    conn = sqlite3.connect("file:%s?mode=ro" % _uri(path), uri=True, timeout=30.0)
    try:
        found = {row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' "
            "AND name IN ('settings', 'schema_version')")}
    finally:
        conn.close()
    return len(found) == 2


def _leave_note(copy: str, manifest: Dict[str, Any], target: str, moment: float,
                by: Optional[str], present: Optional[str] = None,
                as_of_backup: bool = False,
                counts: Optional[Dict[str, int]] = None
                ) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
    """Write the note of this restore (`trailgrep.server.restored`) into `copy`, the
    copy of the store that is about to get its place, and return `(the note, what was
    done with access)`. `(None, None)`, with the file untouched, when the database is
    not a store.

    In the transaction of the note the copy is made ready in the matter of access
    (`trailgrep.server.restoreaccess`): what the store at `present`, the one that is in
    the data directory now and is only read, took away since the backup stays taken
    away (or, with `as_of_backup`, is left as the backup has it), every session is
    ended, the audit event of the restore is written, and the part `credentials` of the
    note is settled when there was something to compare with. The note that is returned
    is the note as it is in the file then.

    The copy is opened as the store it is, which brings it to the schema of this build,
    under the tenant it is bound to and without a secret key: the note holds no secret.
    The note is written in one transaction of that store, so that whatever else a
    restore has to write into the store it restores is kept or undone with it: the
    pending deletions of the backup are told to wait in it
    (`trailgrep.lifecycle.deletions.wait_after_restore`; `counts["deletions"]` says
    how many). Raises
    `BackupError` when the store cannot be opened or written: the restore then stops
    before it has touched the data directory.
    """
    try:
        if not _is_store(copy):
            return None, None
        from trailgrep.core.tenancy import TENANT_ID
        from trailgrep.store import Store, StoreError
        from trailgrep.store.schema import database_tenant
        from . import restoreaccess, restored
        made_at, name = manifest.get("created_at"), os.path.basename(target)
        # Both files are read before the copy is opened as a store: nothing is written.
        seen = restoreaccess.look(copy, present, backup_made_at=made_at,
                                  as_of_backup=as_of_backup)
        try:
            conn = sqlite3.connect(copy, timeout=30.0)
            try:
                owner = database_tenant(conn)
            finally:
                conn.close()
            store = Store(copy, env={TENANT_ID: owner} if owner else {},
                          clock=lambda: moment)
            try:
                with store.transaction():
                    note = restored.note(store, backup_made_at=made_at, backup=name,
                                         by=by)
                    # The deletions the backup holds as pending wait from here on: a
                    # server that starts on this store sends none of them by itself.
                    from trailgrep.lifecycle import deletions
                    waiting = deletions.wait_after_restore(store, note)
                    if counts is not None:
                        counts["deletions"] = waiting
                    access = restoreaccess.carry(store, seen, backup=name, by=by)
                    noted = restored.pending(store)
            finally:
                store.close()
        except restoreaccess.RestoreAccessError as err:
            raise BackupError("%s: %s Nothing was restored." % (target, err))
        except StoreError as err:
            raise BackupError(
                "The store of %s could not be opened to leave the note of this restore "
                "in it: %s. Nothing was restored." % (target, err))
        # One plain file again, as the copy in the backup is: the store opened it in WAL
        # mode, and only the file itself gets its place in the data directory. Leaving
        # that mode writes the whole log into the file, and the note is read from there.
        conn = sqlite3.connect(copy, timeout=30.0)
        try:
            mode = str(conn.execute("PRAGMA journal_mode = DELETE").fetchone()[0])
            kept = conn.execute("SELECT 1 FROM settings WHERE id = ?",
                                (restored.SETTING,)).fetchone()
        finally:
            conn.close()
    except sqlite3.Error as err:
        raise BackupError("The note of this restore could not be written into the store "
                          "of %s: %s. Nothing was restored." % (target, err))
    beside = [end for end in ("-wal", "-journal") if os.path.exists(copy + end)]
    if mode.lower() != "delete" or beside or kept is None:
        raise BackupError(
            "The store of %s could not be made one file again after the note of this "
            "restore was written into it (journal mode %s%s%s). Nothing was restored."
            % (target, mode, "".join(", %s is beside it" % end for end in beside),
               "" if kept is not None else ", the note is not in the file"))
    # Some builds of SQLite leave the index of the log behind. It holds nothing.
    _remove(copy + "-shm")
    return noted, access


def _occupied(data_dir: str, force: bool) -> List[str]:
    """What the data directory holds, by name. Raises `BackupError` when it holds
    anything and `force` was not given."""
    existing = sorted(os.listdir(data_dir)) if os.path.isdir(data_dir) else []
    if existing and not force:
        raise BackupError(
            "The data directory %s is not empty (it holds %s%s). Restoring would "
            "replace a server's state. Restore into an empty folder, or stop the "
            "server and pass --force; what is replaced is then kept in a replaced-"
            "<time> folder inside the data directory."
            % (data_dir, ", ".join(existing[:3]), " and more" if len(existing) > 3 else ""))
    return existing


def _hold(data_dir: str) -> Optional[int]:
    """Take the data directory for one restore, until `_release`. Two restores at once
    would each move aside what the other one put there and mix the databases of two
    backups. Raises `BackupError` when another restore has it. None where the system or
    the file system has no such lock: the restore then goes on without one."""
    try:
        import fcntl
    except ImportError:
        return None
    try:
        handle = os.open(data_dir, os.O_RDONLY)
    except OSError:
        return None
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(handle)
        raise BackupError("Another restore is at work in %s. This one restored nothing. "
                          "Wait for the other one to end and look at what it restored "
                          "before you run this again." % data_dir)
    except OSError:
        os.close(handle)
        return None
    return handle


def _release(held: Optional[int]) -> None:
    if held is not None:
        try:
            os.close(held)
        except OSError:
            pass


def _newer_text(target: str, stated: int, known: int, checking: bool = False) -> str:
    return ("%s holds store schema version %d, and this build of Trailgrep knows "
            "version %d at most. %s Upgrade Trailgrep to the "
            "version that made the backup, or newer, then restore."
            % (target, stated, known,
               "A restore with this build refuses it." if checking
               else "Nothing was restored."))


def _newer(target: str, stated: int, known: int) -> BackupError:
    return BackupError(_newer_text(target, stated, known))


def _plan_aside(data_dir: str, names: List[str]) -> List[str]:
    """What a forced restore moves out of the way before it puts the databases of the
    backup (`names`) in place: paths relative to the data directory, in the order they
    are moved.

    Those are every database that is there (`_look`), whatever is at the place of a
    database of the backup, whatever is a database by its name or by what is left of its
    header and cannot be read as one, and the `-wal`, `-shm` and `-journal` files of
    each. A database of the replaced state that stayed would be opened by the restored
    server beside the restored ones: a state that never existed. A write-ahead log left
    beside a restored database would be replayed into it and corrupt it.

    Raises `BackupError`, before anything is touched, when a file or a folder of the
    data directory cannot be looked at and has no database's name (it may be or hold
    a database of the state to replace), when something to move, or the place of a
    database of the backup, is on another file system than the data directory (it
    cannot be moved in one step), and when a file is where the backup has a folder.
    """
    seen = _look(data_dir)
    unknown = ["%s (%s)" % (relative, why) for relative, why in seen.unreadable
               if relative.endswith("/") or not _named_like_a_database(relative)]
    if unknown:
        one = len(unknown) == 1
        raise BackupError(
            "%s in the data directory %s cannot be read: %s. A restore cannot tell "
            "whether %s a database of the state it replaces, which the restored server "
            "would open. Nothing was restored. Make %s readable to the user that runs "
            "the restore, or move %s out of the data directory, then restore again."
            % ("This" if one else "These", data_dir, ", ".join(unknown),
               "it is or holds" if one else "they are or hold",
               "it" if one else "them", "it" if one else "them"))
    chosen = []  # type: List[str]
    taken = set()  # type: set
    for relative in (list(names) + seen.databases + [each for each, _ in seen.broken]
                     + [each for each, _ in seen.unreadable]):
        for suffix in ("",) + _SIDE_FILES:
            each = relative + suffix
            if each not in taken and os.path.lexists(_inside(data_dir, each)):
                taken.add(each)
                chosen.append(each)
    home = os.stat(data_dir).st_dev
    far = [each for each in chosen if os.lstat(_inside(data_dir, each)).st_dev != home]
    for name in names:
        folder = os.path.dirname(_inside(data_dir, name))
        while not os.path.lexists(folder):
            folder = os.path.dirname(folder)
        if not os.path.isdir(folder):
            raise BackupError(
                "%s in the data directory %s is a file, and the backup has a folder of "
                "that name, for %s. Nothing was restored. Move it out of the data "
                "directory, then restore again."
                % (os.path.relpath(folder, data_dir).replace(os.sep, "/"), data_dir, name))
        if os.stat(folder).st_dev != home and name not in far:
            far.append(name)
    if far:
        one = len(far) == 1
        raise BackupError(
            "%s of the data directory %s %s on another file system, behind a link: %s. A "
            "forced restore moves what it replaces in one step, and cannot do that from "
            "one file system to another. Nothing was restored. Restore into an empty "
            "folder and put the databases in place yourself, or bring %s back into the "
            "data directory first."
            % ("This" if one else "These", data_dir, "is" if one else "are",
               ", ".join(far), "it" if one else "them"))
    return chosen


def _inside(data_dir: str, relative: str) -> str:
    return os.path.join(data_dir, *relative.split("/"))


def _aside_folder(data_dir: str, now: float) -> str:
    """Make the folder that takes what a forced restore replaces, and return it. It is
    a new one every time: a second restore in the same second, or a restore run again
    after one that failed part way, must not put its databases over the ones an earlier
    restore set aside, which are the only copy of the state before it."""
    base = os.path.join(data_dir, _ASIDE_PREFIX + time.strftime(
        "%Y%m%dT%H%M%SZ", time.gmtime(now)))
    for number in range(1, _ASIDE_NAMES + 1):
        folder = base if number == 1 else "%s-%d" % (base, number)
        try:
            os.mkdir(folder)
            return folder
        except FileExistsError:
            continue
    raise BackupError("The data directory %s holds %d folders of replaced states from "
                      "this second (%s and on). Nothing was replaced. Remove the ones "
                      "that are not needed, then restore again."
                      % (data_dir, _ASIDE_NAMES, os.path.basename(base)))


def _set_aside(data_dir: str, chosen: List[str], now: float
               ) -> Tuple[Optional[str], List[str]]:
    """Move the paths `_plan_aside` chose into a new `replaced-<time>` folder:
    `(the folder, or None when nothing was there to move; the paths moved)`."""
    folder = None  # type: Optional[str]
    moved = []  # type: List[str]
    for relative in chosen:
        source = _inside(data_dir, relative)
        if not os.path.lexists(source):
            continue
        if folder is None:
            folder = _aside_folder(data_dir, now)
        to = _inside(folder, relative)
        os.makedirs(os.path.dirname(to), exist_ok=True)
        try:
            if os.path.islink(source):
                # Made again where it goes, pointing at the same place: moved as it is,
                # a link with a relative target would point somewhere else.
                aim = os.readlink(source)
                if not os.path.isabs(aim):
                    aim = os.path.join(os.path.dirname(source), aim)
                os.symlink(aim, to)
                os.unlink(source)
            else:
                os.replace(source, to)
        except FileNotFoundError:
            continue
        moved.append(relative)
    return folder, moved
