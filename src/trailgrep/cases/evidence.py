"""The fingerprint of a pinned event.

    event_sha256({"_time": "2026-12-21T11:04:58.250Z", "eventName": "CreateAccessKey"})

A pinned event is a copy kept with the case. Its SHA-256 is taken when it is pinned and
kept next to the copy, so a reader of the case, or of its export, can tell that the copy
is still the event that was pinned.

The digest is over the canonical form of the event: the event as JSON with the keys of
every object sorted, no space between tokens, and characters outside ASCII written as
themselves, encoded as UTF-8. In Python:

    json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

Numbers are written as Python writes them (`1`, `1.5`, `1e-07`), which is what to
match when the digest is recomputed elsewhere.
"""

import hashlib
import json
from typing import Any

__all__ = ["canonical_json", "event_sha256"]


def canonical_json(event: Any) -> str:
    """The one text form of an event that its digest is taken over."""
    return json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      default=str)


def event_sha256(event: Any) -> str:
    """The SHA-256 of the canonical form of an event, as 64 lower-case hex digits."""
    text = canonical_json(event)
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
