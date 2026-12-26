"""The receipt of a segment of new events: what makes it part of its index.

    <index>/added.<segment id>.<size>.<identity>     an object without content

For indexes with receipts (`"commits": 2`), a writer reserves the receipt name
with PENDING before the segment becomes visible. Publication replaces PENDING
with an empty receipt. Cancellation replaces the same version with VOID. Only
one transition can win. A folder uses a lock on that receipt's inode. A bucket
uses the tag of the reservation and a conditional replacement. Stores without
these operations keep the older protocol of creating the receipt exclusively
after writing the segment.

A listing supplies the receipt name and length. Pending and void receipts are
nonempty, so earlier readers also exclude these segments. A segment with no
receipt and no commit evidence can have lost a real acknowledgment. Recovery
leaves that case unresolved and searches report a partial result.

A committed receipt names the expected segment size. A missing or resized
segment is an index error. Once a commit record names the segment the receipt
can be retired. If the publication request times out, the replacement or the
commit record may already prove that the events were accepted.

An index made before there were receipts has none and its settings do not say so: its
segments of new events are part of it from the moment they are stored, as they always
were.
"""

from __future__ import annotations

import re
from typing import Optional, Tuple

from .commit import tag_of

__all__ = ["PREFIX", "PENDING", "VOID", "name_of", "parts_of"]

PREFIX = "added."
#: Installed before a segment can appear. A writer and a recovering worker
#: compete to replace this exact version with an empty receipt or VOID.
PENDING = b"TGPENDING1\n"
#: The content of a receipt that stands for nothing.
VOID = b"TGVOID1\n"
_ID = re.compile(r"[0-9A-Za-z_-]{1,128}\Z")
_TAG = re.compile(r"[0-9A-Za-z]{1,64}\Z")


def name_of(segment_id: str, size: int, uid: Optional[str] = None) -> str:
    """The name of the receipt of a segment of this size, in the index with this
    identity. ValueError for a segment id a name cannot carry."""
    if not _ID.match(segment_id):
        raise ValueError("a segment id is letters, digits, _ and -: %r" % (segment_id,))
    tag = tag_of(uid)
    return "%s%s.%d%s" % (PREFIX, segment_id, size, "." + tag if tag else "")


def parts_of(name: str) -> Optional[Tuple[str, int, str]]:
    """`(segment id, size, identity)` from the name of a receipt, the identity as
    `commit.tag_of` gives it and "" when the name carries none; None for any other
    name."""
    if not name.startswith(PREFIX):
        return None
    parts = name[len(PREFIX):].split(".")
    if len(parts) not in (2, 3) or not _ID.match(parts[0]) or not parts[1] \
            or not all(letter in "0123456789" for letter in parts[1]) \
            or (len(parts) == 3 and not _TAG.match(parts[2])):
        return None
    return parts[0], int(parts[1]), parts[2] if len(parts) == 3 else ""
