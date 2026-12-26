"""The version history of rules: the body after every change, who made it and when.

    history = RuleHistory(state)
    history.record(record, actor, "update")     # right after a write through the rulebook
    history.snapshot(records)                   # pick up changes made by anyone else
    history.list(rule_id)                       # newest first, with the keys that changed
    history.get(rule_id, 3)                     # one version with its document

Version 1 is the rule as it was first seen, and every later version is the rule after one
change, so the newest version is always the rule as it is now and "the previous body" of
any change is the version before it. Versions are numbered per rule and never reused.

Rules are changed through the rulebook (the API), by a rule sync and by installing a
pack. The rulebook records its own writes with the caller's name. `snapshot` is run by
the detect service whenever the stored rules changed, and records every rule whose
store version moved since its newest kept version; the name then comes from the rule
record (`updated_by`), which the sync and the pack installer fill in. Two changes by
another writer inside one tick of the service are kept as one version.

History is bounded: `trailgrep.detect.state.MAX_VERSIONS` per rule, oldest dropped first.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional

import yaml

from .rules import SERVER_KEYS
from .store import _actor_name

__all__ = ["RuleHistory", "document_of", "changed_keys"]

#: Server keys that say something about the rule's state and stay visible in a version.
_SHOWN_SERVER_KEYS = ("managed_by", "promoted_at", "promoted_by")
_NOT_COMPARED = SERVER_KEYS | frozenset(("updated_by", "updated_at"))


def document_of(body: Dict[str, Any]) -> Dict[str, Any]:
    """The rule document inside a stored body: what can be sent back as a rule."""
    return {key: value for key, value in body.items() if key not in SERVER_KEYS}


def changed_keys(before: Optional[Dict[str, Any]], after: Dict[str, Any]) -> List[str]:
    """The top-level rule keys that differ between two bodies, in name order."""
    if before is None:
        return []
    names = (set(before) | set(after)) - _NOT_COMPARED
    return sorted(name for name in names if before.get(name) != after.get(name))


class RuleHistory(object):
    """state: a `DetectState`."""

    def __init__(self, state: Any) -> None:
        self.state = state
        self._marks: Optional[Dict[str, int]] = None

    def _known(self) -> Dict[str, int]:
        if self._marks is None:
            self._marks = dict(self.state.version_marks())
        return self._marks

    # -- writing -----------------------------------------------------------------

    def record(self, record: Any, actor: Any = None, change: str = "update",
               by: Optional[str] = None) -> Optional[Dict[str, Any]]:
        """Keep the stored rule `record` as the newest version of its rule."""
        body = dict(record.body)
        who = by or (_actor_name(actor) if actor is not None else None) \
            or body.get("updated_by") or getattr(record, "created_by", None) or "system"
        made = self.state.record_version(record.id, body, record.version,
                                         getattr(record, "updated_at", None), str(who), change,
                                         ignore=("updated_by", "updated_at"))
        self._known()[record.id] = record.version
        return made

    def snapshot(self, records: Iterable[Any], actor: Any = None,
                 change: Optional[str] = None) -> int:
        """Record every rule of `records` (store records) whose store version is not the
        one its newest kept version was taken from. Returns how many were recorded."""
        marks = self._known()
        made = 0
        for record in records:
            if marks.get(record.id) == record.version:
                continue
            label = change or ("create" if record.version == 1 and record.id not in marks
                               else "update")
            if self.record(record, actor, label) is not None:
                made += 1
        return made

    def forget(self, rule_id: str) -> None:
        self._known().pop(rule_id, None)

    # -- reading -----------------------------------------------------------------

    @staticmethod
    def _view(entry: Dict[str, Any], before: Optional[Dict[str, Any]], newest: int,
              full: bool) -> Dict[str, Any]:
        body = entry["body"]
        out = {
            "version": entry["version"], "at": entry["at"], "by": entry["by"],
            "change": entry["change"], "current": entry["version"] == newest,
            "name": body.get("name"), "status": body.get("status"),
            "severity": body.get("severity"),
            "changed": changed_keys(before["body"] if before is not None else None, body),
        }
        if full:
            document = document_of(body)
            out["rule"] = document
            out["yaml"] = yaml.safe_dump(document, sort_keys=False, default_flow_style=False,
                                         width=100, allow_unicode=True)
            for key in _SHOWN_SERVER_KEYS:
                if body.get(key) is not None:
                    out[key] = body[key]
        return out

    def list(self, rule_id: str) -> List[Dict[str, Any]]:
        """Every kept version, newest first, without the documents."""
        entries = self.state.versions(rule_id, bodies=True)
        newest = entries[0]["version"] if entries else 0
        out = []
        for position, entry in enumerate(entries):
            before = entries[position + 1] if position + 1 < len(entries) else None
            out.append(self._view(entry, before, newest, False))
        return out

    def get(self, rule_id: str, number: int) -> Optional[Dict[str, Any]]:
        """One version with its rule document and YAML, or None when it is not kept."""
        entry = self.state.version(rule_id, number)
        if entry is None:
            return None
        before = self.state.version(rule_id, number - 1)
        entries = self.state.versions(rule_id)
        return self._view(entry, before, entries[0]["version"] if entries else number, True)

    def body(self, rule_id: str, number: int) -> Optional[Dict[str, Any]]:
        entry = self.state.version(rule_id, number)
        return entry["body"] if entry is not None else None
