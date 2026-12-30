"""Rule sync: take a zip or tarball of a rules repository and apply it, all or nothing.

    files = read_archive(data)                 # {path: bytes}; raises SyncError if unsafe
    report = sync_rules(store, data, actor)    # validates everything, then applies

**Reading the archive.** Nothing is written to disk: members are read into memory. The
archive is refused as a whole when a member has an absolute path, a `..` part, a drive
letter, a backslash or a control character in its name, when it is a link, a device or a
FIFO, when a rule file is larger than `MAX_FILE_BYTES`, when the rule files together are
larger than `MAX_TOTAL_BYTES` (sizes are measured while reading, not taken from the
headers), or when there are more than `MAX_MEMBERS` members.

**Which files are rules.** `*.yaml` and `*.yml`, skipping names that start with `_` or
`pack.` and folders that start with `.` or `_` (so CI workflows are not taken for
rules). When the repository has a `rules/` folder (at the top, or below the single top
folder that hosting sites add to a download), only files inside it are read.

**All or nothing.** Every file must parse and validate, ids must be unique, correlation
rules must name rules that exist, and every inline test must pass. One problem refuses
the whole sync and nothing changes. Then, in one store transaction: new rules are
created, changed rules updated, and rules that an earlier sync created and this archive
no longer holds are removed. Rules made by hand are never removed.

**A rule that is changed while the archive is checked.** The stored rules are read once,
the archive is sorted against them and its inline tests are run, which takes a while, and
only then is anything written. In the transaction that writes, every rule the sync
decided on is looked at again: a rule of the archive, or one it would remove, that
another request changed, deleted or created since it was read refuses the whole sync
(`rule_changed`) and nothing changes. So a rule is never reported `unchanged` when it no
longer is what the archive says, and no change made through the API is written over or
deleted without the sync having seen it. The same archive can be sent again.

**Who may sync.** A sync writes rules with the status their files give and removes rules,
so it needs the permission `rules:promote` as a whole (`can_promote`); without it nothing
is read and the sync is refused (`forbidden`). What it does to each rule is still asked
where every writer of a rule asks, `trailgrep.core.promotion.settle`, which also says
which stamps the written rule carries: when it was made active and by whom, and the mark
of an active rule that the archive sends back to staging or pauses.
"""

from __future__ import annotations

import io
import stat
import tarfile
import time
import zipfile
from typing import Any, Dict, List, Optional, Tuple

from trailgrep.core.promotion import STANDING_KEYS, Refused, settle

from .alerting import iso
from .rules import (Rule, RuleError, check_rule_set, is_rule_file_name, parse_rule_text,
                    storage_doc, validate_rule)
from .store import _actor_name
from .testing import run_rule_tests

__all__ = ["sync_rules", "read_archive", "rules_from_files", "SyncError", "MAX_ARCHIVE_BYTES",
           "MAX_FILE_BYTES", "MAX_TOTAL_BYTES", "MAX_MEMBERS"]

MAX_ARCHIVE_BYTES = 50 * 1024 * 1024
MAX_FILE_BYTES = 1024 * 1024
MAX_TOTAL_BYTES = 32 * 1024 * 1024
MAX_MEMBERS = 20000
MAX_PROBLEMS = 200
MANAGED_BY = "sync"


class SyncError(ValueError):
    """A sync that was refused. Nothing was changed.

    code: unsafe_archive | bad_archive | too_large | no_rules | invalid_rules |
    tests_failed | rule_changed | forbidden | store_error. problems: `[{"file", "field",
    "message"}]`.
    """

    def __init__(self, message: str, code: str = "invalid_rules",
                 problems: Optional[List[Dict[str, Any]]] = None):
        ValueError.__init__(self, message)
        self.message = message
        self.code = code
        self.problems = list(problems or [])

    def to_dict(self) -> Dict[str, Any]:
        return {"code": self.code, "message": self.message,
                "problems": self.problems[:MAX_PROBLEMS],
                "problem_count": len(self.problems)}


# --------------------------------------------------------------------------- reading


def _safe_name(name: str) -> str:
    """The member name as a clean relative path, or SyncError."""
    if not isinstance(name, str) or not name:
        raise SyncError("The archive has a member without a name.", "unsafe_archive")
    if any(ord(char) < 32 or ord(char) == 127 for char in name):
        raise SyncError("The archive has a member with a control character in its name.",
                        "unsafe_archive")
    shown = name if len(name) <= 200 else name[:200] + "..."
    if "\\" in name:
        raise SyncError("The archive member %r has a backslash in its name." % shown,
                        "unsafe_archive")
    if name.startswith("/") or (len(name) > 1 and name[1] == ":"):
        raise SyncError("The archive member %r has an absolute path." % shown, "unsafe_archive")
    parts = [part for part in name.split("/") if part not in ("", ".")]
    if any(part == ".." for part in parts):
        raise SyncError("The archive member %r points outside the archive (`..`)." % shown,
                        "unsafe_archive")
    return "/".join(parts)


def _wanted(path: str) -> bool:
    parts = path.split("/")
    if any(part.startswith((".", "_")) for part in parts[:-1]):
        return False
    return is_rule_file_name(parts[-1])


class _Budget(object):
    def __init__(self, max_file: int, max_total: int) -> None:
        self.max_file = max_file
        self.max_total = max_total
        self.total = 0

    def read(self, handle: Any, path: str) -> bytes:
        data = handle.read(self.max_file + 1)
        if len(data) > self.max_file:
            raise SyncError("%s is larger than %d bytes; a rule file is never that big."
                            % (path, self.max_file), "too_large")
        self.total += len(data)
        if self.total > self.max_total:
            raise SyncError("The rule files in the archive are larger than %d bytes together."
                            % self.max_total, "too_large")
        return data


def _read_zip(data: bytes, budget: _Budget, max_members: int) -> Dict[str, bytes]:
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, ValueError, OSError) as err:
        raise SyncError("The upload is not a readable zip file: %s" % err, "bad_archive")
    files: Dict[str, bytes] = {}
    with archive:
        members = archive.infolist()
        if len(members) > max_members:
            raise SyncError("The archive has more than %d members." % max_members, "too_large")
        for info in members:
            path = _safe_name(info.filename)
            kind = stat.S_IFMT((info.external_attr >> 16) & 0xFFFF)
            if kind not in (0, stat.S_IFREG, stat.S_IFDIR):
                raise SyncError("The archive member %r is a link or a special file." % path,
                                "unsafe_archive")
            if info.is_dir() or not path or not _wanted(path):
                continue
            if info.flag_bits & 0x1:
                raise SyncError("The archive member %r is encrypted." % path, "bad_archive")
            try:
                with archive.open(info) as handle:
                    files[path] = budget.read(handle, path)
            except SyncError:
                raise
            except Exception as err:  # noqa: BLE001 - a damaged member
                raise SyncError("The archive member %r cannot be read: %s" % (path, err),
                                "bad_archive")
    return files


def _read_tar(data: bytes, budget: _Budget, max_members: int) -> Dict[str, bytes]:
    try:
        archive = tarfile.open(fileobj=io.BytesIO(data), mode="r:*")
    except (tarfile.TarError, ValueError, OSError, EOFError) as err:
        raise SyncError("The upload is not a readable zip or tar file: %s" % err, "bad_archive")
    files: Dict[str, bytes] = {}
    count = 0
    try:
        with archive:
            for member in archive:
                count += 1
                if count > max_members:
                    raise SyncError("The archive has more than %d members." % max_members,
                                    "too_large")
                if member.type in (tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.GNUTYPE_LONGNAME,
                                   tarfile.GNUTYPE_LONGLINK):
                    continue
                path = _safe_name(member.name)
                if not (member.isfile() or member.isdir()):
                    raise SyncError("The archive member %r is a link or a special file." % path,
                                    "unsafe_archive")
                if member.isdir() or not path or not _wanted(path):
                    continue
                handle = archive.extractfile(member)
                if handle is None:
                    continue
                files[path] = budget.read(handle, path)
    except SyncError:
        raise
    except (tarfile.TarError, OSError, EOFError, ValueError) as err:
        raise SyncError("The archive is damaged: %s" % err, "bad_archive")
    return files


def _rules_folder(files: Dict[str, bytes]) -> Dict[str, bytes]:
    """Keep only what is under `rules/` when the repository has such a folder."""
    for depth in (0, 1):
        inside = {}
        tops = set()
        for path, data in files.items():
            parts = path.split("/")
            tops.add(parts[0])
            if len(parts) > depth + 1 and parts[depth] == "rules":
                inside[path] = data
        if inside and (depth == 0 or len(tops) == 1):
            return inside
    return files


def read_archive(data: bytes, max_file_bytes: int = MAX_FILE_BYTES,
                 max_total_bytes: int = MAX_TOTAL_BYTES, max_members: int = MAX_MEMBERS,
                 max_archive_bytes: int = MAX_ARCHIVE_BYTES) -> Dict[str, bytes]:
    """The rule files of a zip or tar archive (plain, gzip, bzip2 or xz), by path.
    Raises `SyncError` for an archive that is unsafe, unreadable or too large."""
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise SyncError("Upload a zip or tar archive of the rules repository.", "bad_archive")
    if len(data) > max_archive_bytes:
        raise SyncError("The upload is larger than %d bytes." % max_archive_bytes, "too_large")
    data = bytes(data)
    budget = _Budget(max_file_bytes, max_total_bytes)
    if data[:2] == b"PK":
        files = _read_zip(data, budget, max_members)
    else:
        files = _read_tar(data, budget, max_members)
    return _rules_folder(files)


# --------------------------------------------------------------------------- validating


def _problem(error: RuleError) -> List[Dict[str, Any]]:
    found = [{"file": error.file, "field": name, "message": text}
             for name, text in (error.problems or [])]
    return found or [{"file": error.file, "field": error.field, "message": error.message}]


def rules_from_files(files: Dict[str, bytes]) -> Tuple[List[Rule], List[Dict[str, Any]]]:
    """Parse and validate every file. Returns the rules that loaded and every problem."""
    rules: List[Rule] = []
    problems: List[Dict[str, Any]] = []
    for path in sorted(files):
        try:
            text = files[path].decode("utf-8")
        except UnicodeDecodeError:
            problems.append({"file": path, "field": None, "message": "is not UTF-8 text"})
            continue
        try:
            rules.append(parse_rule_text(text, path))
        except RuleError as err:
            problems.extend(_problem(err))
    for clash in check_rule_set(rules):
        problems.extend(_problem(clash))
    return rules, problems


def _stored(rule: Rule, **stamps: Any) -> Dict[str, Any]:
    return storage_doc(rule, managed_by=MANAGED_BY, sync_path=rule.path, **stamps)


def _same(old: Dict[str, Any], new: Dict[str, Any]) -> bool:
    skip = ("created_at", "updated_at", "created_by", "updated_by") + STANDING_KEYS
    return ({key: value for key, value in old.items() if key not in skip}
            == {key: value for key, value in new.items() if key not in skip})


def _moved(store: Any, read: Dict[str, Any], ids: Any) -> List[str]:
    """The rules among `ids` that are not stored as they were read: changed, deleted or
    created since. read: rule id -> the record that was read; no entry for a rule that
    was not there. Called inside the transaction that writes."""
    now = dict((record.id, record.version) for record in store.list_all("rules"))
    return sorted(rule_id for rule_id in set(ids)
                  if now.get(rule_id) != getattr(read.get(rule_id), "version", None))


def sync_rules(store: Any, data: Any, actor: Any = None, *, prune: bool = True,
               run_tests: bool = True, dry_run: bool = False, lookups: Any = None,
               can_promote: bool = True, now: Optional[float] = None,
               **limits: Any) -> Dict[str, Any]:
    """Validate an archive (bytes) or a `{path: bytes}` mapping and apply it to the store.

    Raises `SyncError` (nothing changed) for an unsafe archive, an invalid rule, an id
    used twice, an unknown member rule or a failing inline test, and for a caller
    without `rules:promote` (`can_promote` False). Returns
    `{"applied", "created", "updated", "unchanged", "deleted", "rules", "files", "tests"}`.
    now: the time of the sync in epoch seconds, for the stamps of the rules it writes.
    """
    if not can_promote:
        raise SyncError("A sync writes rules with the status their files give and removes "
                        "rules, so it needs the permission rules:promote.", "forbidden")
    files = dict(data) if isinstance(data, dict) else read_archive(data, **limits)
    if not files:
        raise SyncError("The archive holds no rule files (*.yaml or *.yml).", "no_rules")
    rules, problems = rules_from_files(files)

    existing = dict((record.id, record) for record in store.list_all("rules"))
    incoming = dict((rule.id, rule) for rule in rules)
    removed = sorted(rule_id for rule_id, record in existing.items()
                     if prune and record.body.get("managed_by") == MANAGED_BY
                     and rule_id not in incoming)
    remaining = (set(existing) - set(removed)) | set(incoming)
    for rule in rules:
        for member in rule.members:
            if member not in remaining:
                field = rule.correlation_kind or "sequence"
                problems.append({"file": rule.path, "field": field,
                                 "message": "names the rule %s, which is not in the archive and "
                                            "not on the server" % member})
    if problems:
        raise SyncError("%d problem(s) in the archive; nothing was changed." % len(problems),
                        "invalid_rules", problems)

    tests = {"passed": 0, "failed": 0}
    if run_tests:
        others = []
        for rule_id, record in existing.items():
            if rule_id in incoming or rule_id in removed:
                continue
            try:                         # member rules a correlation test may need
                others.append(validate_rule(dict(record.body, tests=[])))
            except RuleError:
                continue
        report = run_rule_tests(rules + others, lookups)
        tests = {"passed": report.passed, "failed": report.failed}
        if report.failed:
            failures = [{"file": result.path, "field": "tests[%d]" % result.index,
                         "message": "%s: %s" % (result.name, result.message)}
                        for result in report.failures()]
            raise SyncError("%d inline test(s) fail; nothing was changed." % report.failed,
                            "tests_failed", failures)

    created, updated, unchanged = [], [], []
    for rule in rules:
        record = existing.get(rule.id)
        if record is None:
            created.append(rule.id)
        elif _same(record.body, _stored(rule)):
            unchanged.append(rule.id)
        else:
            updated.append(rule.id)
    result = {"applied": False, "dry_run": bool(dry_run), "files": len(files),
              "rules": len(rules), "created": created, "updated": updated,
              "unchanged": unchanged, "deleted": removed, "tests": tests}
    if dry_run:
        return result
    try:
        with store.transaction():
            # What is written below was decided on the rules as they were read before the
            # inline tests ran. Nothing is written unless each of them still is that rule.
            moved = _moved(store, existing, list(incoming) + removed)
            if moved:
                raise SyncError(
                    "%d rule(s) were changed by another request while the archive was "
                    "checked; nothing was changed. Send the archive again." % len(moved),
                    "rule_changed",
                    [{"file": incoming[rule_id].path if rule_id in incoming
                      else existing[rule_id].body.get("sync_path"), "field": None,
                      "message": "the rule %s was changed, deleted or created by another "
                                 "request after this sync read it" % rule_id}
                     for rule_id in moved])
            who, when = _actor_name(actor), iso(time.time() if now is None else now)
            for rule in rules:
                if rule.id not in created and rule.id not in updated:
                    continue
                old = existing.get(rule.id)
                _, stamps = settle(old.body if old is not None else None, rule.status,
                                   can_promote, who, when)
                if old is None:
                    store.create("rules", _stored(rule, **stamps), actor=actor, id=rule.id)
                else:
                    store.update("rules", rule.id, _stored(rule, **stamps),
                                 version=old.version, actor=actor)
            for rule_id in removed:
                settle(existing[rule_id].body, None, can_promote, who, when)
                for exception in store.list_all("rule_exceptions", {"rule_id": rule_id}):
                    store.delete("rule_exceptions", exception.id, actor=actor)
                store.delete("rules", rule_id, version=existing[rule_id].version, actor=actor)
    except Refused as err:
        raise SyncError(err.message, "forbidden")
    except SyncError:
        raise
    except Exception as err:  # noqa: BLE001 - the transaction undid everything
        raise SyncError("The store refused the change, so nothing was changed: %s" % err,
                        "store_error")
    result["applied"] = True
    return result
