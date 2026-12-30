"""Record and page types, ids, timestamps, actors, cursors and audit summaries."""

import base64
import hashlib
import json
import os
import time
from datetime import datetime, timezone
from typing import Any, Dict, Iterator, List, Mapping, Optional

from .errors import ValidationError
from .secrets import REDACTED

_CROCKFORD = "0123456789abcdefghjkmnpqrstvwxyz"
_ID_CHARACTERS = 26
_ACTOR_KEYS = ("id", "type", "name", "ip", "via", "user_id", "key_id", "session_id",
               "user_agent", "key_created_by")
_ACTOR_PREFIXES = {"usr_": "user", "key_": "api_key", "scim_": "scim", "sso_": "sso"}


class Record:
    """One stored resource.

    body is a plain dict. In records returned by read calls, secret fields hold the
    redacted marker and private fields are absent.
    """

    __slots__ = ("id", "kind", "body", "version", "created_at", "updated_at", "created_by")

    def __init__(self, id: str, kind: str, body: Dict[str, Any], version: int,
                 created_at: str, updated_at: str, created_by: Optional[str]):
        self.id = id
        self.kind = kind
        self.body = body
        self.version = version
        self.created_at = created_at
        self.updated_at = updated_at
        self.created_by = created_by

    def to_dict(self) -> Dict[str, Any]:
        return {"id": self.id, "kind": self.kind, "body": self.body,
                "version": self.version, "created_at": self.created_at,
                "updated_at": self.updated_at, "created_by": self.created_by}

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Record) and self.to_dict() == other.to_dict()

    def __repr__(self) -> str:
        return "Record(kind=%r, id=%r, version=%r)" % (self.kind, self.id, self.version)


class Page:
    """One page of a listing. `next_cursor` is None on the last page."""

    __slots__ = ("items", "next_cursor")

    def __init__(self, items: List[Record], next_cursor: Optional[str]):
        self.items = items
        self.next_cursor = next_cursor

    def __iter__(self) -> Iterator[Record]:
        return iter(self.items)

    def __len__(self) -> int:
        return len(self.items)

    def to_dict(self) -> Dict[str, Any]:
        return {"items": [item.to_dict() for item in self.items],
                "next_cursor": self.next_cursor}


def new_id(prefix: str, now: Optional[float] = None) -> str:
    """`<prefix>_<26 characters>`: 48 bits of milliseconds, then 80 random bits.

    Ids made later sort later, which keeps listings and logs easy to read. The random
    part comes from the operating system, so ids cannot be guessed.
    """
    millis = int((time.time() if now is None else now) * 1000) & ((1 << 48) - 1)
    return id_text(prefix, (millis << 80) | int.from_bytes(os.urandom(10), "big"))


def id_text(prefix: str, number: int) -> str:
    """`<prefix>_<26 characters>` for a number of up to 130 bits. Every id has this form,
    and the order of two ids as text is the order of their numbers."""
    chars = []
    for _ in range(_ID_CHARACTERS):
        chars.append(_CROCKFORD[number & 31])
        number >>= 5
    return "%s_%s" % (prefix, "".join(reversed(chars)))


def timestamp(epoch: float) -> str:
    """RFC 3339 UTC with microseconds; fixed width, so text order is time order."""
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_timestamp(text: str) -> float:
    """Epoch seconds from the RFC 3339 forms this package writes (and close relatives)."""
    value = text.strip()
    if value.endswith(("Z", "z")):
        value = value[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        raise ValidationError("not an RFC 3339 time: %r" % (text,))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


def actor_dict(actor: Any) -> Dict[str, Any]:
    """Normalise whatever a caller passed as `actor` into the audit actor object.

    Accepts None (the system), an id string, a mapping, or any object with an
    `audit_actor()` method (a `trailgrep.auth` principal).
    """
    if actor is None:
        return {"id": "system", "type": "system"}
    if hasattr(actor, "audit_actor"):
        actor = actor.audit_actor()
    if isinstance(actor, str):
        kind = "system" if actor == "system" else "actor"
        for prefix, name in _ACTOR_PREFIXES.items():
            if actor.startswith(prefix):
                kind = name
        return {"id": actor, "type": kind}
    if isinstance(actor, Mapping):
        if not actor.get("id"):
            raise ValidationError("actor needs an id")
        shown = {key: actor[key] for key in _ACTOR_KEYS if actor.get(key) is not None}
        shown.setdefault("type", "actor")
        return shown
    raise ValidationError("actor must be None, an id, a mapping or a principal")


def encode_cursor(kind: str, order: str, seq: int, digest: str) -> str:
    raw = json.dumps({"k": kind, "o": order, "s": seq, "f": digest},
                     separators=(",", ":")).encode("ascii")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def decode_cursor(cursor: str, kind: str, order: str, digest: str) -> int:
    """Return the sequence number to continue after; reject a cursor from elsewhere."""
    try:
        raw = base64.urlsafe_b64decode(cursor.encode("ascii") + b"=" * (-len(cursor) % 4))
        data = json.loads(raw.decode("ascii"))
        seq = data["s"]
        same = (data["k"], data["o"], data["f"]) == (kind, order, digest)
    except (ValueError, KeyError, TypeError, UnicodeError):
        raise ValidationError("cursor is not valid", field="cursor")
    if not same or not isinstance(seq, int) or isinstance(seq, bool):
        raise ValidationError(
            "cursor belongs to a different listing (kind, order or filters changed)",
            field="cursor")
    return seq


def filter_digest(filters: Optional[Mapping[str, Any]]) -> str:
    text = json.dumps(filters or {}, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


def summarize(value: Any, depth: int = 0) -> Any:
    """Shrink a redacted body for an audit event: long text and long lists are cut."""
    if isinstance(value, dict):
        if value.get("has_secret") is True and "redacted" in value:
            return REDACTED
        if depth >= 6:
            return "{...}"
        return {str(key): summarize(item, depth + 1) for key, item in value.items()}
    if isinstance(value, list):
        if depth >= 6:
            return "[...]"
        shown = [summarize(item, depth + 1) for item in value[:20]]
        if len(value) > 20:
            shown.append("... %d more" % (len(value) - 20))
        return shown
    if isinstance(value, str) and len(value) > 200:
        return value[:200] + "... (%d characters)" % len(value)
    return value


def changed_paths(before: Any, after: Any, prefix: str = "", depth: int = 0) -> List[str]:
    """Dotted paths whose values differ, at most three levels deep. Names only."""
    if isinstance(before, dict) and isinstance(after, dict) and depth < 3:
        paths = []  # type: List[str]
        for key in sorted(set(before) | set(after), key=str):
            name = "%s.%s" % (prefix, key) if prefix else str(key)
            if key not in before or key not in after:
                paths.append(name)
            elif before[key] != after[key]:
                paths.extend(changed_paths(before[key], after[key], name, depth + 1))
        return paths
    return [] if before == after else [prefix or "body"]
