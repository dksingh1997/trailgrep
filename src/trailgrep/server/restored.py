"""The note a restore leaves in the store it restored.

    restored.note(store, backup_made_at="2026-12-24T10:00:00Z",
                  backup="trailgrep-2026-12-24.tar.gz", by="operator@example.com")
    restored.pending(store)     # None, or the note with the parts that are still open
    restored.settle(store, "holds")

A backup holds the databases of the data directory as they were when it was written.
What is not in a backup went on since: the events stay in the search engine, the keys
people were given stay with them, the files of the push buffers stay on the disk. A
restored store is older than all of that. A legal hold placed since the backup is not
in it, a retention period that was lengthened since is short again, a deletion that
finished since is pending again, a key that was revoked since is valid again. A server
that took the restored store for the truth would remove events and let people in on
the word of a state that is over.

So `trailgrep restore` (`trailgrep.server.backup.restore`) writes a note into the store
it restores, before that store gets its place in the data directory: no server opens a
restored store without one. The note says when the restore ran, which backup it took,
who ran it, and which parts of the server have work to do before the store is trusted
in their matter (`PARTS`). A part looks at `pending` (or `waits`) before it acts on the
store, does its work, and says `settle`. Health lists a warning that names the open
parts until the last one has settled (`health_item`).

The note is in the store itself, as the setting `server.restored`. It travels with the
data directory, every process of a server reads the same one, and a part can settle in
the transaction of its own work, so that the work and the word that it is done are kept
or undone together:

    with store.transaction():
        ...put back what the restore lost...
        restored.settle(store, "holds")

Only this module writes that setting. The store refuses a write or a delete of it from
anywhere else (the settings API, `trailgrep config apply`), so that nobody ends the wait
of a part by hand. It can be read like any setting.

The value is `{"restored_at", "backup_made_at", "backup", "by", "open": [part, ...],
"settled": [{"part", "at"}, ...]}`. The parts are kept as values, never as the names of
fields: the store takes a field named `credentials` below a setting for a secret.

A data directory that was restored by a release from before this note carries none:
`pending` is None on it, nothing waits and health says nothing. Nothing tells such a
store from one that was never restored. A part that was added to `PARTS` after a note
was written is not open in that note. A part this release does not know (the note was
written by a newer one) stays open here, and is named by health, until a release that
knows it has settled it.
"""

import threading
from contextlib import contextmanager
from typing import Any, Dict, Iterator, List, Optional

from trailgrep.store import KINDS, ValidationError, add_guard, add_validator, timestamp

__all__ = ["SETTING", "PARTS", "NAMES", "KIND", "REFUSAL", "note", "pending", "settle",
           "waits", "last", "health_item"]

#: The setting the note is kept in.
SETTING = "server.restored"

#: The parts of the server that have work to do after a restore, each with what it
#: compares the restored store with. One line here adds a part.
PARTS = (
    ("holds", "legal holds placed or released since the backup"),
    ("retention", "retention periods changed since the backup"),
    ("deletions", "deletions the backup lists as pending"),
    ("audit", "audit events the backup still had to write to the audit log"),
    ("credentials", "keys, sessions and users revoked, ended or deleted since the backup"),
    ("buffers", "accepted events in push buffers that the restored databases do not name"),
)
#: The names of the parts, in the order they are listed in.
NAMES = tuple(name for name, _ in PARTS)

#: The kind of the item health lists while a part is open.
KIND = "restore_unsettled"
#: What the store answers to a write or a delete of the setting from anywhere else.
REFUSAL = ("%s is the note that `trailgrep restore` leaves in the store, and the server "
           "settles it part by part. It cannot be written or deleted as a setting."
           % SETTING)
_TEXT_MOST = 500
_PAGE = "/settings/health"
_OWN = threading.local()


@contextmanager
def _writing() -> Iterator[None]:
    """While this module writes the setting, on this thread."""
    before = getattr(_OWN, "depth", 0)
    _OWN.depth = before + 1
    try:
        yield
    finally:
        _OWN.depth = before


def _only_here(body: Any, ctx: Any) -> None:
    """The store asks this before it creates, changes or deletes a setting."""
    if getattr(ctx, "id", None) == SETTING and not getattr(_OWN, "depth", 0):
        raise ValidationError(REFUSAL, field="name")


def _register() -> None:
    spec = KINDS.get("settings")
    if spec is None:            # a store package without settings has no note to guard
        return
    if _only_here not in spec.validators:
        add_validator("settings", _only_here)
    if _only_here not in spec.guards:
        add_guard("settings", _only_here)


_register()


def _known(part: Any) -> str:
    if part not in NAMES:
        raise ValueError("%r is not a part of the restore note; the parts are %s"
                         % (part, ", ".join(NAMES)))
    return str(part)


def _text(value: Any) -> Optional[str]:
    return None if value is None else str(value)[:_TEXT_MOST]


def _in_order(names: List[str]) -> List[str]:
    """Each name once: the known parts in the order of `PARTS`, then any other."""
    return [name for name in NAMES if name in names] + sorted(
        set(name for name in names if name not in NAMES))


def last(store: Any) -> Optional[Dict[str, Any]]:
    """The note of the last restore of this store, whether or not every part has settled:
    `{"restored_at", "backup_made_at", "backup", "by", "open": [...], "settled":
    [{"part", "at"}, ...]}`. None on a store that was not restored, or was restored by a
    release from before the note."""
    value = store.get_setting(SETTING, None)
    if value is None:
        return None
    if not isinstance(value, dict):
        # Not what this module writes. A value is here only because a restore put one,
        # so every part looks again; none of them is told that it is settled.
        value = {}
    listed = value.get("open")
    opened = [name for name in listed if isinstance(name, str)] \
        if isinstance(listed, list) else list(NAMES)
    done = value.get("settled")
    return {"restored_at": _text(value.get("restored_at")),
            "backup_made_at": _text(value.get("backup_made_at")),
            "backup": _text(value.get("backup")), "by": _text(value.get("by")),
            "open": _in_order(opened),
            "settled": [{"part": _text(item.get("part")), "at": _text(item.get("at"))}
                        for item in (done if isinstance(done, list) else [])
                        if isinstance(item, dict)]}


def pending(store: Any) -> Optional[Dict[str, Any]]:
    """None, or `{"restored_at", "backup_made_at", "backup", "by", "open": [...]}` while
    a part has not settled: `open` names those parts, in the order of `PARTS`. The times
    are texts as the store and the backup write them (`trailgrep.store.parse_timestamp`
    reads both). One read of the store, and no write."""
    found = last(store)
    if found is None or not found["open"]:
        return None
    del found["settled"]
    return found


def waits(store: Any, part: str) -> bool:
    """Whether `part` has not settled since the last restore. False without a note."""
    _known(part)
    found = last(store)
    return found is not None and part in found["open"]


def note(store: Any, *, backup_made_at: Any, backup: Any, by: Any) -> Dict[str, Any]:
    """Write the note of a restore into `store`, the restored store, with every part
    open, and return what `pending` returns. Restore calls it before the store gets its
    place in the data directory.

    `backup_made_at` is when the backup was written, as its manifest says it; `backup`
    is the name of the backup file; `by` is who ran the restore, as the caller says it
    (nothing here looks an account up). The time of the restore is the store's clock. A
    note that is already in the store (it came with the backup, whose data directory
    had been restored itself) is replaced: this restore is the one the parts have to
    settle.

    One transaction of the store, like `settle`: a caller that has more to write into
    the store it restores opens a transaction around both, and the note is kept or
    undone with that work. The store does not have to be in its place yet.
    """
    value = {"restored_at": timestamp(store.now()), "backup_made_at": _text(backup_made_at),
             "backup": _text(backup), "by": _text(by), "open": list(NAMES), "settled": []}
    with store.transaction():
        with _writing():
            store.set_setting(SETTING, value)
        found = pending(store)
    assert found is not None
    return found


def settle(store: Any, part: str) -> bool:
    """`part` says that its work after the restore is done. True when this call settled
    it; False, with nothing written, when it was settled before or the store has no
    note. Raises ValueError for a name that is not in `PARTS`.

    One transaction of the store: inside a caller's transaction it is kept or undone
    with the caller's work, and of two processes that settle the same part one does and
    the other finds it done.
    """
    name = _known(part)
    with store.transaction():
        found = last(store)
        if found is None or name not in found["open"]:
            return False
        found["open"] = [other for other in found["open"] if other != name]
        found["settled"].append({"part": name, "at": timestamp(store.now())})
        with _writing():
            store.set_setting(SETTING, found)
    return True


def health_item(store: Any) -> Optional[Dict[str, Any]]:
    """The warning health lists while a part is open, in the shape of
    `HealthService.attention`; None when nothing is open. It names the open parts, and
    says so when the keys and users of the backup are held until an administrator
    releases them (`trailgrep.server.restoreaccess`)."""
    found = pending(store)
    if found is None:
        return None
    words = dict(PARTS)
    waiting = ["%s (%s)" % (name, words[name]) if name in words else name
               for name in found["open"]]
    held = ""
    if "credentials" in found["open"]:
        from . import restoreaccess
        held = restoreaccess.health_text(store)
    return {
        "kind": KIND, "severity": "warning",
        "title": "This server was restored from a backup and %s not settled yet" % (
            "1 part is" if len(waiting) == 1 else "%d parts are" % len(waiting)),
        "detail": "The data directory was restored %s by %s from the backup %s, written "
                  "%s. A restored store is older than the events, keys and buffers "
                  "around it. A part is settled when it has compared the store with what "
                  "happened since the backup. Not settled yet: %s.%s"
                  % (found["restored_at"] or "at an unknown time", found["by"] or "unknown",
                     found["backup"] or "of an unknown name",
                     found["backup_made_at"] or "at an unknown time", "; ".join(waiting),
                     held),
        "count": len(waiting), "since": found["restored_at"],
        "link": {"path": _PAGE, "query": {}}, "action": "Open system health"}
