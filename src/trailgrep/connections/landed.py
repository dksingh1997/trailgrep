"""Retention for landed objects.

Events that arrive by HTTP push, through an API pull or from a stream are first written
("landed") as gzipped NDJSON objects in the system object store (`objstore_url`, by
default the folder `objects` in the data directory) and are indexed from there:

    collect/<collect rule id>/<source folder>/<yyyy>/<mm>/<dd>/<hh>/<uuid>.ndjson.gz

`<collect rule id>` is the collect rule of the connection (`cr_` and 26 characters).
`<source folder>` is its source type with every character outside `A-Z a-z 0-9 . _ -`
replaced by `_`. The date and the hour are UTC and come from this server's clock at the
moment the oldest event of the object was received. `<uuid>` is random. The key is built
by `trailgrep.ingest.push.object_key`.

Nothing else deletes these objects. With `landed_retention_days` set (0, the default,
keeps them forever) `sweep` deletes the old ones, once an hour, from the service tick.
It is written so that it cannot delete anything else:

  * It lists `collect/` in the system store and nothing more. It never opens a storage
    account, so the files of a bucket connection are not even looked at.
  * A key must match the whole layout above, with a real date and hour. Any other key
    is left alone, also under `collect/`.
  * An object is old only when the hour in its key ended more than the retention ago
    and it was last modified more than the retention ago. The key says when the events
    arrived and survives a copy to another bucket; the modification time keeps objects
    that were restored or copied back a short while ago.
  * An object that still waits to be indexed is kept, however old it is.
  * An object that cannot be deleted is counted and logged, and the sweep goes on.

A file that a push request left under its provisional name (`PROVISIONAL_ROOT`) is
deleted by the same sweep when it is as old. It was never accepted and is never
indexed, so no list and no look keeps it, and it is not counted with what a backfill is
told is gone. Nothing else under that folder is deleted.

What was deleted is logged for each connection prefix, written to the audit log as
`landed_objects.delete` by the system, and remembered for each collect rule, so that a
backfill over a prefix whose objects are gone says so (`removed_under`).
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional, Set, Tuple

from .metering import rfc3339

SETTING = "landed_retention_days"
ROOT = "collect/"
AUDIT_ACTION = "landed_objects.delete"
SWEEP_SECONDS = 3600.0       # how often the service tick starts a sweep
DAY = 86400.0
HOUR = 3600.0
MAX_DAYS = 36500             # the largest value the setting takes
LOGGED_FAILURES = 20         # failed deletions logged one by one in a sweep
AUDITED_PREFIXES = 50        # prefixes listed in one audit entry

# A collect rule id as `trailgrep.store.records.new_id` makes it.
_RULE_ID = r"cr_[0-9abcdefghjkmnpqrstvwxyz]{26}"
#: The whole key of a landed object. Nothing that does not match it is ever deleted.
LANDED_KEY = re.compile(
    r"\Acollect/(?P<rule>" + _RULE_ID + r")/(?P<source>[A-Za-z0-9._-]+)/"
    r"(?P<year>[0-9]{4})/(?P<month>[0-9]{2})/(?P<day>[0-9]{2})/(?P<hour>[0-9]{2})/"
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.ndjson\.gz\Z")
_RULE_IN_PATH = re.compile(r"(?:\A|/)collect/(" + _RULE_ID + r")(?:/|\Z)")
#: The folder a buffer object of a push request is in until the request is accepted
#: (`runtime.Written`): the object is written there, under its provisional name, and
#: is moved to its own key under `collect/` only when it is on the list, as the last
#: step before the answer. A file in this folder was therefore never accepted, whatever
#: database the server runs on: its request was refused, or its process was killed
#: before the answer. Nothing reads such a file. The folder is one of its own, so that
#: whoever reads the folder of a connection under `collect/` (a backfill, an index rule
#: over it, a tool that is not Trailgrep) finds accepted objects there and nothing else.
PROVISIONAL_ROOT = "arriving/"


def provisional_key(key: str) -> str:
    """The name a buffer object of a push request has until the request is accepted:
    `arriving/<collect rule id>/<source folder>/<yyyy>-<mm>-<dd>-<hh>-<uuid>.ndjson.gz`
    for the object `collect/<collect rule id>/<source folder>/<yyyy>/<mm>/<dd>/<hh>/
    <uuid>.ndjson.gz`. One folder for a connection, and not one for every hour: the
    files in it are few and short-lived, and no empty folder stays behind for each
    hour. A key that is not in the landed layout keeps its path, under the folder."""
    if landed_hour(key) is None:
        return PROVISIONAL_ROOT + str(key)
    parts = key.split("/")
    return PROVISIONAL_ROOT + "/".join(parts[1:3]) + "/" + "-".join(parts[3:])


def provisional_folder(folder: str) -> str:
    """Where the provisional files of a connection are, for its folder
    `collect/<collect rule id>/<source folder>/`."""
    return PROVISIONAL_ROOT + folder[len(ROOT):]


def provisional_object(name: str) -> Optional[str]:
    """The key of the buffer object that `name` is the provisional name of, or None
    for any name that is not exactly what `provisional_key` makes of a landed key."""
    if not isinstance(name, str) or not name.startswith(PROVISIONAL_ROOT):
        return None
    parts = name[len(PROVISIONAL_ROOT):].split("/")
    stamp = parts[-1].split("-", 4)
    if len(parts) != 3 or len(stamp) != 5:
        return None
    key = ROOT + "/".join(parts[:2] + stamp)
    return key if landed_hour(key) is not None else None


def retention_days(svc: Any) -> int:
    """The `landed_retention_days` setting as a whole number of days; 0 is off.

    A value that is not a whole number from 1 to 36500 is read as 0: a setting this
    code does not understand must never delete anything.
    """
    value = (getattr(svc.app, "config", None) or {}).get(SETTING)
    if isinstance(value, bool):
        return 0
    if isinstance(value, str) and value.strip().isdigit():
        value = int(value.strip())
    if not isinstance(value, int) or value < 1 or value > MAX_DAYS:
        return 0
    return value


def landed_hour(key: str) -> Optional[Tuple[str, str, float]]:
    """`(collect prefix, source folder, start of the hour as epoch seconds)` of a landed
    object key, or None for any key that is not exactly in the landed layout."""
    found = LANDED_KEY.match(key) if isinstance(key, str) else None
    if found is None:
        return None
    try:
        start = datetime(int(found.group("year")), int(found.group("month")),
                         int(found.group("day")), int(found.group("hour")),
                         tzinfo=timezone.utc)
    except ValueError:    # month 13, day 40, hour 25: not a key Trailgrep wrote
        return None
    return ROOT + found.group("rule") + "/", found.group("source"), start.timestamp()


def _pending_keys(svc: Any) -> Set[str]:
    """Every landed object that still waits to be indexed: the buffers of push and
    stream connections, and the pages of a pull that are not indexed yet."""
    keys = set(svc.state.all_pending())
    for record in svc.store.list_all("connections"):
        waiting = svc.state.get(record.id).get("pending")
        if isinstance(waiting, dict):
            keys.update(str(key) for key in waiting.get("keys") or [])
    return keys


def _modified(info: Any) -> Optional[float]:
    try:
        return float(info.last_modified.timestamp())
    except Exception:  # noqa: BLE001 - an object without a time is never old enough
        return None


def sweep(svc: Any, now: Optional[float] = None) -> Dict[str, Any]:
    """Delete the landed objects that are older than `landed_retention_days`.

    Returns what was done: `{"enabled", "retention_days", "cutoff", "seen", "removed",
    "bytes", "failed", "kept_pending", "ignored", "provisional", "prefixes", "error"}`.
    `seen` counts the landed objects that were looked at, `ignored` the keys under
    `collect/` that are not in the landed layout, `provisional` the old files under a
    provisional name that were deleted, `prefixes` what was deleted under each
    connection prefix. Never raises: a store that cannot be listed is `error`, and the
    next sweep tries again.
    """
    now = svc.now() if now is None else float(now)
    days = retention_days(svc)
    out: Dict[str, Any] = {"enabled": days > 0, "retention_days": days, "cutoff": None,
                           "seen": 0, "removed": 0, "bytes": 0, "failed": 0,
                           "kept_pending": 0, "ignored": 0, "provisional": 0,
                           "prefixes": [], "error": None}
    if not days:
        return out
    cutoff = now - days * DAY
    out["cutoff"] = rfc3339(cutoff)
    groups: Dict[Tuple[str, str], Dict[str, Any]] = {}
    failures: List[str] = []
    try:
        store = svc.clients.system_store()
        pending = _pending_keys(svc)
        from . import unlisted    # here: it reads the layout of the keys from this module
        open_from = unlisted.unsettled(svc)
        for info in store.list(ROOT):
            found = landed_hour(info.key)
            if found is None:
                out["ignored"] += 1
                continue
            out["seen"] += 1
            prefix, source, start = found
            modified = _modified(info)
            if start + HOUR > cutoff or modified is None or modified > cutoff:
                continue
            if info.key in pending or start >= open_from.get(prefix, start + 1):
                # It waits to be indexed, or it is a buffer file of a push connection
                # that has not looked through that hour yet: no list may name it, and
                # it may hold events a sender was told are stored.
                out["kept_pending"] += 1
                continue
            try:
                store.delete(info.key)
            except Exception as err:  # noqa: BLE001 - one object must not stop the sweep
                out["failed"] += 1
                if len(failures) < LOGGED_FAILURES:
                    failures.append("%s: %s: %s" % (info.key, type(err).__name__,
                                                    " ".join(str(err).split())[:200]))
                continue
            size = int(getattr(info, "size", 0) or 0)
            out["removed"] += 1
            out["bytes"] += size
            group = groups.setdefault((prefix, source), {
                "prefix": prefix + source + "/", "collect_prefix": prefix, "objects": 0,
                "bytes": 0, "oldest": start, "newest": start})
            group["objects"] += 1
            group["bytes"] += size
            group["oldest"] = min(group["oldest"], start)
            group["newest"] = max(group["newest"], start)
        for info in store.list(PROVISIONAL_ROOT):
            _provisional(store, info, pending, cutoff, out, failures)
    except Exception as err:  # noqa: BLE001 - said in the log; the next sweep tries again
        out["error"] = "%s: %s" % (type(err).__name__, " ".join(str(err).split())[:200])
    _report(svc, out, groups, failures, now, days)
    return out


def _provisional(store: Any, info: Any, pending: Set[str], cutoff: float,
                 out: Dict[str, Any], failures: List[str]) -> None:
    """Delete a file that a push request left under its provisional name, when it is
    as old as a landed object that is deleted. Any other key is left alone.

    Such a file was never accepted, so it is never indexed: it is not kept as one
    that waits, nor for a connection that has not looked through its folder. One
    whose buffer object is on a list is left to the connection, which settles the
    two together (`unlisted.finishing`)."""
    key = provisional_object(info.key)
    found = landed_hour(key) if key is not None else None
    if found is None:
        return
    modified = _modified(info)
    if found[2] + HOUR > cutoff or modified is None or modified > cutoff or key in pending:
        return
    try:
        store.delete(info.key)
    except Exception as err:  # noqa: BLE001 - one object must not stop the sweep
        out["failed"] += 1
        if len(failures) < LOGGED_FAILURES:
            failures.append("%s: %s: %s" % (info.key, type(err).__name__,
                                            " ".join(str(err).split())[:200]))
        return
    out["provisional"] += 1


def _report(svc: Any, out: Dict[str, Any], groups: Mapping[Any, Dict[str, Any]],
            failures: List[str], now: float, days: int) -> None:
    """Log, remember and audit what a sweep did. Nothing is written for a sweep that
    found nothing to delete and had no failure."""
    log = svc.app.log
    for key in sorted(groups):
        group = groups[key]
        out["prefixes"].append({
            "prefix": group["prefix"], "objects": group["objects"], "bytes": group["bytes"],
            "oldest_hour": rfc3339(group["oldest"]), "newest_hour": rfc3339(group["newest"])})
        log("connections: landed retention (%d days) deleted %d object(s), %d bytes, under "
            "%s, received from %s to %s"
            % (days, group["objects"], group["bytes"], group["prefix"],
               rfc3339(group["oldest"]), rfc3339(group["newest"] + HOUR)))
        try:
            svc.state.add_landed_removed(group["collect_prefix"], group["objects"],
                                         group["bytes"], group["newest"] + HOUR, now, days)
        except Exception as err:  # noqa: BLE001 - the objects are gone either way
            log("connections: landed retention could not note what it deleted under "
                "%s: %s: %s" % (group["prefix"], type(err).__name__, err))
    if out["provisional"]:
        log("connections: landed retention (%d days) deleted %d file(s) that push "
            "requests had left under a provisional name. Their requests were refused, "
            "or their process was killed before the answer: none of them was indexed."
            % (days, out["provisional"]))
    for line in failures:
        log("connections: landed retention could not delete %s" % (line,))
    if out["failed"] > len(failures):
        log("connections: landed retention could not delete %d more object(s); they are "
            "tried again in the next sweep" % (out["failed"] - len(failures),))
    if out["error"]:
        log("connections: landed retention stopped early, the object store failed: %s"
            % (out["error"],))
    if not out["removed"] and not out["failed"] and not out["provisional"]:
        return
    try:
        from trailgrep.auth import Principal
        svc.app.audit(
            Principal.system(), AUDIT_ACTION, target="landed_objects",
            detail={"retention_days": days, "cutoff": out["cutoff"],
                    "removed": out["removed"], "bytes": out["bytes"],
                    "failed": out["failed"], "kept_pending": out["kept_pending"],
                    "provisional": out["provisional"],
                    "prefixes": out["prefixes"][:AUDITED_PREFIXES],
                    "prefixes_total": len(out["prefixes"])},
            outcome="success" if not out["failed"] and not out["error"] else "failure")
    except Exception as err:  # noqa: BLE001 - the sweep is done; say that it is unaudited
        log("connections: landed retention was not audited: %s: %s"
            % (type(err).__name__, err))


def sweep_safely(svc: Any, now: Optional[float] = None) -> Optional[Dict[str, Any]]:
    """`sweep` for the service tick: one at a time, and it never raises. None when
    another sweep is still running."""
    lock = svc.landed_lock
    if not lock.acquire(False):
        return None
    try:
        return sweep(svc, now)
    except Exception as err:  # noqa: BLE001 - the tick goes on
        svc.app.log("connections: landed retention stopped: %s: %s"
                    % (type(err).__name__, err))
        return None
    finally:
        lock.release()


def removed_under(svc: Any, prefix: Any, account: Optional[Mapping[str, Any]] = None
                  ) -> Optional[Dict[str, Any]]:
    """What retention deleted where an index rule reads, or None for nothing.

    prefix: the prefix of the rule. account: its storage account, when it has one; a
    rule can also reach landed objects through an account that points at the folder or
    bucket of `objstore_url`. The collect rule id in the path says whose objects they
    were; ids are random, so one found here is one this server wrote.

        {"prefix": "collect/cr_.../", "objects": 12, "bytes": 3456,
         "newest": "2026-11-19T12:00:00Z", "last_removed_at": "2026-12-20T12:00:00Z",
         "retention_days": 30}

    `newest` is the end of the newest hour an object was deleted from.
    """
    account = account or {}
    where = "/".join(str(part).strip("/") for part in (
        account.get("path"), account.get("prefix"), prefix) if part)
    found = _RULE_IN_PATH.search(where)
    if found is None:
        return None
    try:
        row = svc.state.landed_removed(ROOT + found.group(1) + "/")
    except Exception:  # noqa: BLE001 - a note that cannot be read is no note
        return None
    if row is None:
        return None
    return {"prefix": row["prefix"], "objects": int(row["objects"]),
            "bytes": int(row["bytes"]), "newest": rfc3339(row["newest"]),
            "last_removed_at": rfc3339(row["at"]),
            "retention_days": row["retention_days"]}


def removed_sentence(found: Mapping[str, Any]) -> str:
    """One sentence for a person about objects that retention deleted."""
    count = int(found.get("objects") or 0)
    return ("%d object%s that Trailgrep had written under %s %s deleted by retention "
            "(`landed_retention_days` was %s), the newest received before %s, and cannot "
            "be read again. Events that were indexed from them stay searchable."
            % (count, "" if count == 1 else "s", found.get("prefix"),
               "was" if count == 1 else "were", found.get("retention_days"),
               found.get("newest")))


__all__ = ["AUDIT_ACTION", "LANDED_KEY", "PROVISIONAL_ROOT", "ROOT", "SETTING",
           "SWEEP_SECONDS", "landed_hour", "provisional_folder", "provisional_key",
           "provisional_object", "removed_sentence", "removed_under", "retention_days",
           "sweep", "sweep_safely"]
