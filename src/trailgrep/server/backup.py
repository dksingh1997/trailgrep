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

The manifest records the Trailgrep and SQLite versions, the schema version of the store,
and the size, SHA-256 and integrity check of every database. Restore checks all of it,
refuses a backup whose schema is newer than this build knows (upgrade Trailgrep first) and
refuses to write into a data directory that holds anything, unless `force` is given;
then what it replaces is moved into `replaced-<time>/` inside the data directory, not
deleted.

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
import sqlite3
import tarfile
import tempfile
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

__all__ = ["BackupError", "backup", "restore", "verify", "read_manifest", "find_databases",
           "current_index_prefix", "prefix_difference", "FORMAT", "MANIFEST_NAME",
           "STORE_FILE", "PREFIX_KEY"]

FORMAT = 1
MANIFEST_NAME = "manifest.json"
DATABASE_FOLDER = "databases"
STORE_FILE = "trailgrep.db"
_MAGIC = b"SQLite format 3\x00"
_SIDE_FILES = ("-wal", "-shm", "-journal")
_SKIP_FOLDERS = ("replaced-",)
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


def _is_sqlite(path: str) -> bool:
    """Whether the file starts as a SQLite database does. An `OSError` when its first
    bytes cannot be read: then nobody can say."""
    with open(path, "rb") as handle:
        return handle.read(len(_MAGIC)) == _MAGIC


def _why(err: OSError) -> str:
    return err.strerror or type(err).__name__


def find_databases(data_dir: str, unreadable: Optional[List[str]] = None
                   ) -> Tuple[List[str], Dict[str, int]]:
    """`(relative paths of the SQLite databases, what else is there)`.

    A database is recognised by its first bytes, not by its name. Links are not
    followed, and the `-wal`, `-shm` and `-journal` files of a database belong to it and
    are neither databases nor "something else". The second value counts the other files:
    `{"files": n, "bytes": n}`.

    A file whose first bytes cannot be read may be a database, and a folder that cannot
    be listed may hold one. Each is added to `unreadable` as `path (reason)`, a folder
    with a `/` after its path, and is not counted with the other files; `backup` gives
    the list and refuses to write a backup that would leave one out. A caller that gives
    no list gets such a file counted with the other files, as before. A file or a folder
    that is gone since its folder was listed is nothing to back up and is passed over.
    """
    found = []  # type: List[str]
    other = {"files": 0, "bytes": 0}
    refused = []  # type: List[OSError]
    for folder, dirs, names in os.walk(data_dir, onerror=refused.append):
        dirs[:] = sorted(name for name in dirs
                         if not os.path.islink(os.path.join(folder, name))
                         and not name.startswith(_SKIP_FOLDERS)
                         and name not in _SYSTEM_FOLDERS)
        for name in sorted(names):
            path = os.path.join(folder, name)
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            if name.endswith(_SIDE_FILES) and os.path.isfile(
                    path[:-len([end for end in _SIDE_FILES if name.endswith(end)][0])]):
                continue
            relative = os.path.relpath(path, data_dir).replace(os.sep, "/")
            try:
                database = _is_sqlite(path)
            except FileNotFoundError:
                continue
            except OSError as err:
                if unreadable is not None:
                    unreadable.append("%s (%s)" % (relative, _why(err)))
                    continue
                database = False
            if database:
                found.append(relative)
            else:
                other["files"] += 1
                try:
                    other["bytes"] += os.path.getsize(path)
                except OSError:
                    pass
    if unreadable is not None:
        for err in refused:
            if isinstance(err, FileNotFoundError) or not err.filename:
                continue
            relative = os.path.relpath(str(err.filename), data_dir).replace(os.sep, "/")
            unreadable.append("%s/ (%s)" % (relative, _why(err)))
        unreadable.sort()
    return found, other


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


def backup(data_dir: str, target: str, now: Optional[float] = None, force: bool = False,
           version: Optional[str] = None, index_prefix: Optional[str] = None,
           verify_copy: bool = False) -> Dict[str, Any]:
    """Write a backup of `data_dir` to the file `target` and return its manifest.

    Raises `BackupError` when the data directory holds no database, when a file or a
    folder in it cannot be read (it may be or hold a database, and is never left out
    quietly), when `target` exists (unless `force`) or cannot be written, and when a copy
    fails its integrity check. The file appears under its name only when it is complete. `index_prefix` is
    the deployment's prefix in the engine; without it, this process's own.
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
    blocked = []  # type: List[str]
    names, other = find_databases(data_dir, blocked)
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
    if STORE_FILE not in names:
        raise BackupError("%s holds no %s, so there is nothing to back up. Is this the "
                          "data directory of a Trailgrep server?" % (data_dir, STORE_FILE))
    moment = time.time() if now is None else float(now)
    if version is None:
        from .app import VERSION as version  # noqa: N811
    folder = os.path.dirname(target) or "."
    if not os.path.isdir(folder):
        raise BackupError("The folder %s does not exist. Create it first." % folder)
    entries = []  # type: List[Dict[str, Any]]
    store_version = None  # type: Optional[int]
    work = tempfile.mkdtemp(prefix=".trailgrep-backup-", dir=folder)
    partial = os.path.join(work, "backup.partial")
    copies = []  # type: List[Tuple[str, str]]
    try:
        for position, name in enumerate(names):
            copy = os.path.join(work, "db-%d" % position)
            try:
                _snapshot(os.path.join(data_dir, *name.split("/")), copy)
                schema, user_version, integrity = _schema_versions(copy)
            except sqlite3.Error as err:
                raise BackupError("The database %s could not be copied: %s. Nothing was "
                                  "written." % (name, err))
            if integrity != "ok":
                raise BackupError("The copy of %s fails SQLite's integrity check (%s). "
                                  "Nothing was written. Check the disk, then run: sqlite3 "
                                  "%s \"PRAGMA integrity_check;\""
                                  % (name, integrity[:200], os.path.join(data_dir, name)))
            if name == STORE_FILE:
                store_version = schema
            entries.append({"path": name, "bytes": os.path.getsize(copy),
                            "sha256": _sha256(copy), "schema_version": schema,
                            "user_version": user_version, "integrity": integrity})
            copies.append((name, copy))
        manifest = {
            "format": FORMAT, "product": "trailgrep", "created_at": _stamp(moment),
            "trailgrep_version": version, "sqlite_version": sqlite3.sqlite_version,
            "store_schema_version": store_version,
            "known_store_schema_version": known_schema_version(),
            "databases": entries, "not_included": other,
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
        if verify_copy:
            # Reopen and check the actual archive before replacing a recovery
            # point. Its format is detected from the contents, not the suffix.
            try:
                problems = verify(partial)
            except (tarfile.TarError, EOFError) as err:
                raise BackupError("Recovery snapshot is unreadable: %s" % err) from err
            if problems:
                raise BackupError("Recovery snapshot failed verification: %s" % problems[0])
            with open(partial, "r+b") as handle:
                os.fsync(handle.fileno())
        os.replace(partial, target)
        if verify_copy and hasattr(os, "O_DIRECTORY"):
            descriptor = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        return manifest
    except OSError as err:
        raise BackupError("The backup could not be written to %s: %s." % (
            target, err.strerror or err))
    finally:
        _discard(work)


def _discard(work: str) -> None:
    """Remove a work folder this module made, and the files it put there."""
    try:
        for name in os.listdir(work):
            try:
                os.unlink(os.path.join(work, name))
            except OSError:
                pass
        os.rmdir(work)
    except OSError:
        pass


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


def verify(target: str) -> List[str]:
    """Problems of a backup file: an empty list when every database is there, matches
    its checksum and passes SQLite's integrity check."""
    problems = []  # type: List[str]
    with _open(target) as archive:
        manifest = _manifest_of(archive, target)
        work = tempfile.mkdtemp(prefix=".trailgrep-verify-")
        try:
            for position, entry in enumerate(manifest["databases"]):
                copy = os.path.join(work, "db-%d" % position)
                try:
                    _extract(archive, entry, copy, target)
                    integrity = _schema_versions(copy)[2]
                    if integrity != "ok":
                        problems.append("%s fails SQLite's integrity check: %s"
                                        % (entry["path"], integrity[:200]))
                except BackupError as err:
                    problems.append(str(err))
                except sqlite3.Error as err:
                    problems.append("%s cannot be opened as a database: %s"
                                    % (entry["path"], err))
        finally:
            _discard(work)
    return problems


def restore(target: str, data_dir: str, force: bool = False, now: Optional[float] = None,
            known_version: Optional[Callable[[], int]] = None,
            index_prefix: Optional[str] = None) -> Dict[str, Any]:
    """Put the databases of the backup `target` into `data_dir`; returns the manifest
    with `restored` (the paths written), `replaced_into` (where what was there went, or
    None) and `index_prefix_differs` (`prefix_difference`, or None).

    Raises `BackupError`, with the data directory untouched, when the backup is damaged,
    when its store schema is newer than this build knows, and, unless `force` is given,
    when the data directory holds anything or the backup is from a deployment with
    another index prefix than this process has (`index_prefix`, default its own). Stop
    the server before restoring.
    """
    data_dir = os.path.abspath(data_dir)
    moment = time.time() if now is None else float(now)
    known = (known_version or known_schema_version)()
    with _open(target) as archive:
        manifest = _manifest_of(archive, target)
        if not manifest["databases"]:
            raise BackupError("%s holds no database, so there is nothing to restore." % target)
        stated = manifest.get("store_schema_version")
        if isinstance(stated, int) and stated > known:
            raise _newer(target, stated, known)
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
        existing = sorted(os.listdir(data_dir)) if os.path.isdir(data_dir) else []
        if existing and not force:
            raise BackupError(
                "The data directory %s is not empty (it holds %s%s). Restoring would "
                "replace a server's state. Restore into an empty folder, or stop the "
                "server and pass --force; what is replaced is then kept in a replaced-"
                "<time> folder inside the data directory."
                % (data_dir, ", ".join(existing[:3]), " and more" if len(existing) > 3 else ""))
        try:
            os.makedirs(data_dir, exist_ok=True)
            work = tempfile.mkdtemp(prefix=".trailgrep-restore-", dir=data_dir)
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
                                      "(%s). Nothing was restored." % (target, entry["path"], err))
                if integrity != "ok":
                    raise BackupError("%s is damaged: %s fails SQLite's integrity check. "
                                      "Nothing was restored." % (target, entry["path"]))
                if entry["path"] == STORE_FILE and isinstance(schema, int) and schema > known:
                    raise _newer(target, schema, known)
                staged.append((entry["path"], copy))
            replaced_into = None
            if existing:
                replaced_into = _set_aside(data_dir, [name for name, _ in staged], moment)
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
    found = dict(manifest)
    found["restored"] = [name for name, _ in staged]
    found["replaced_into"] = replaced_into
    found["index_prefix_differs"] = differs
    return found


def _newer(target: str, stated: int, known: int) -> BackupError:
    return BackupError("%s holds store schema version %d, and this build of Trailgrep knows "
                       "version %d at most. Nothing was restored. Upgrade Trailgrep to the "
                       "version that made the backup, or newer, then restore."
                       % (target, stated, known))


def _set_aside(data_dir: str, names: List[str], now: float) -> Optional[str]:
    """Move the databases a restore is about to replace, with their `-wal`, `-shm` and
    `-journal` files, into `replaced-<time>/`. A write-ahead log left beside a restored
    database would be replayed into it and corrupt it."""
    folder = os.path.join(data_dir, "replaced-%s" % time.strftime(
        "%Y%m%dT%H%M%SZ", time.gmtime(now)))
    moved = False
    for name in names:
        for suffix in ("",) + _SIDE_FILES:
            path = os.path.join(data_dir, *name.split("/")) + suffix
            if not os.path.lexists(path):
                continue
            to = os.path.join(folder, *name.split("/")) + suffix
            os.makedirs(os.path.dirname(to), exist_ok=True)
            os.replace(path, to)
            moved = True
    return folder if moved else None
