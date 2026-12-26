"""The audit outbox.

Every mutating store call writes one audit event in the same transaction as the change,
so an event exists if and only if the change happened. Another component drains the
outbox into the `_audit` index:

    events = store.drain_audit(500)       # oldest first; nothing is removed yet
    index_them(events)                    # may fail or crash: events stay in the outbox
    store.ack_audit([e["id"] for e in events])

Delivery is at least once. Each event has a stable `event_id`, so the indexer can drop a
repeat. Events never contain secret values: bodies are the redacted form, and private
fields (password and key hashes) are left out.
"""

import json
import sqlite3
from typing import Any, Dict, Iterable, List, Optional

from .errors import ValidationError
from .kinds import KindSpec, is_secret_key
from .records import actor_dict, changed_paths, new_id, summarize, timestamp
from .secrets import REDACTED

AUDIT_TYPE = "trailgrep:audit"
MAX_DRAIN = 5000


def scrub(value: Any, depth: int = 0) -> Any:
    """Redact anything in free-form event detail whose key name looks like a secret."""
    if isinstance(value, dict):
        if depth >= 6:
            return "{...}"
        return {str(key): (REDACTED if is_secret_key(str(key)) and item is not None
                           else scrub(item, depth + 1))
                for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [scrub(item, depth + 1) for item in list(value)[:50]]
    if isinstance(value, str) and len(value) > 500:
        return value[:500] + "... (%d characters)" % len(value)
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


class AuditMixin:
    """Audit methods of `Store`."""

    def _audit_event(self, conn: sqlite3.Connection, who: Dict[str, Any], action: str,
                     resource: Optional[Dict[str, Any]], outcome: str,
                     detail: Optional[Dict[str, Any]] = None,
                     before: Any = None, after: Any = None,
                     changed: Optional[List[str]] = None) -> str:
        now = self.now()  # type: ignore[attr-defined]
        event = {"event_id": new_id("aud", now), "_time": timestamp(now),
                 "_type": AUDIT_TYPE, "actor": who, "action": action, "outcome": outcome}
        if resource:
            event["resource"] = resource
        if before is not None:
            event["before"] = before
        if after is not None:
            event["after"] = after
        if changed is not None:
            event["changed"] = changed
        if detail:
            event["detail"] = scrub(detail)
        conn.execute("INSERT INTO audit_outbox (event_id, time, event) VALUES (?, ?, ?)",
                     (event["event_id"], event["_time"],
                      json.dumps(event, separators=(",", ":"), default=str)))
        return event["event_id"]

    def _audit_change(self, conn: sqlite3.Connection, who: Dict[str, Any], op: str,
                      spec: KindSpec, record_id: str, old: Optional[Dict[str, Any]],
                      new: Optional[Dict[str, Any]],
                      detail: Optional[Dict[str, Any]] = None) -> None:
        if not spec.audit:
            return
        shown = new if new is not None else old
        resource = {"kind": spec.name, "id": record_id}
        label = shown.get(spec.label) if spec.label and isinstance(shown, dict) else None
        if isinstance(label, str) and spec.label not in spec.private:
            resource["name"] = label[:200]
        before = summarize(self._public(spec, old)) if old is not None else None  # type: ignore[attr-defined]
        after = summarize(self._public(spec, new)) if new is not None else None  # type: ignore[attr-defined]
        changed = changed_paths(old, new) if old is not None and new is not None else None
        self._audit_event(conn, who, "%s.%s" % (spec.singular, op), resource, "success",
                          detail, before, after, changed)

    def record_audit(self, actor: Any, action: str,
                     resource: Optional[Dict[str, Any]] = None, outcome: str = "success",
                     detail: Optional[Dict[str, Any]] = None) -> str:
        """Write an audit event for something that is not a store change.

        Use it for sign-ins, denied requests, queries and exports. `action` is
        `<area>.<verb>`, for example `auth.login` or `query.run`. `outcome` is
        `success`, `failure` or `denied`. Returns the event id.
        """
        if not isinstance(action, str) or not action:
            raise ValidationError("audit action must be a non-empty string")
        if outcome not in ("success", "failure", "denied"):
            raise ValidationError("audit outcome must be success, failure or denied")
        who = actor_dict(actor)
        with self.transaction() as conn:  # type: ignore[attr-defined]
            return self._audit_event(conn, who, action, scrub(resource) if resource else None,
                                     outcome, detail)

    def drain_audit(self, limit: int = 500) -> List[Dict[str, Any]]:
        """The oldest events not yet acknowledged, oldest first.

        Each event is the document to index, plus `id`: the outbox id to pass to
        `ack_audit`. Draining does not remove anything; a second call before the ack
        returns the same events.
        """
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise ValidationError("limit must be a positive integer", field="limit")
        with self._reading() as conn:  # type: ignore[attr-defined]
            rows = conn.execute("SELECT id, event FROM audit_outbox ORDER BY id LIMIT ?",
                                (min(limit, MAX_DRAIN),)).fetchall()
        events = []
        for outbox_id, text in rows:
            event = json.loads(text)
            event["id"] = outbox_id
            events.append(event)
        return events

    def ack_audit(self, ids: Iterable[int]) -> int:
        """Remove delivered events from the outbox. Returns how many were removed."""
        wanted = []
        for item in ids:
            if isinstance(item, bool) or not isinstance(item, int):
                raise ValidationError("audit ids must be integers", field="ids")
            wanted.append(item)
        removed = 0
        with self.transaction() as conn:  # type: ignore[attr-defined]
            for start in range(0, len(wanted), 500):
                chunk = wanted[start:start + 500]
                cursor = conn.execute("DELETE FROM audit_outbox WHERE id IN (%s)"
                                      % ", ".join("?" * len(chunk)), chunk)
                removed += cursor.rowcount
        return removed

    def audit_backlog(self) -> int:
        """How many events wait in the outbox. A number that keeps growing means the
        drainer is not running."""
        with self._reading() as conn:  # type: ignore[attr-defined]
            return conn.execute("SELECT COUNT(*) FROM audit_outbox").fetchone()[0]
