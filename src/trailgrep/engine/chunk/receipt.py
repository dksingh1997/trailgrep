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

    <index>/voided.<identity>     the names of the void receipts that were put away

A void receipt is the proof that a publication was cancelled, and whoever took the
work of its writer over may ask for it at any time: a job that was stopped asks when
it is started again. So the proof is never dropped. A void receipt whose segment is
gone, and that is older than a segment without a receipt is kept, is put away: its
name is added to this one record, and then it is removed. The record is the names,
one on a line, after a first line that is empty. It is only ever added to, and it
goes with the index. A name costs its length and one byte, 61 bytes at most for a
segment under 10 GB in an index with an identity: a million cancellations are 61 MB
at most in one file or object, and one name in the listing of the index however
many there are. A look at the index does not read it. It is read when someone asks
about a publication the index holds no trace of.
"""

from __future__ import annotations

import re
from typing import Callable, Iterable, Optional, Set, Tuple

from .commit import tag_of

__all__ = ["PREFIX", "PENDING", "VOID", "VOIDED", "cancelled", "name_of", "parts_of",
           "voided_name", "voided_has", "voided_in", "voided_among", "voided_lines"]

PREFIX = "added."
#: Installed before a segment can appear. A writer and a recovering worker
#: compete to replace this exact version with an empty receipt or VOID.
PENDING = b"TGPENDING1\n"
#: The content of a receipt that stands for nothing.
VOID = b"TGVOID1\n"
#: What the name of the record of the void receipts that were put away begins with.
VOIDED = "voided"
#: What closes a line of that record that its writer did not finish.
_TORN = b"?\n"
#: How much of that record is read at a time by whoever asks it about one name.
VOIDED_BLOCK = 1 << 20
_ID = re.compile(r"[0-9A-Za-z_-]{1,128}\Z")
_TAG = re.compile(r"[0-9A-Za-z]{1,64}\Z")


def cancelled(held: bytes) -> bool:
    """Whether what a receipt holds says that its publication was cancelled: it is
    not empty, and it is not the reservation, whole.

    Only a reservation that is whole can be published, so a receipt that holds
    anything else and is not empty never will be. In a folder a cancellation writes
    `VOID` over the beginning of the reservation and then cuts the file to that
    length, which are two writes. A process that is killed between them leaves
    `VOID` and the end of the reservation behind it, as long as a reservation; a
    machine that loses power before both are on disk may leave the beginning of the
    reservation, as long as `VOID`. Only a cancellation writes either. Read by its
    length alone, the first was a reservation that nobody could publish and nobody
    could cancel: whoever asked what became of the publication was told "it cannot
    be told" every time, and a job stopped at that answer for good."""
    return bool(held) and held != PENDING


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


def voided_name(uid: Optional[str] = None) -> str:
    """The name of the record of the void receipts of the index with this identity
    that were put away. Like a receipt and a commit record it carries the identity,
    so that what is left of an index that is gone is not read for the next one."""
    tag = tag_of(uid)
    return "%s%s" % (VOIDED, "." + tag if tag else "")


def voided_has(data: bytes, name: str) -> bool:
    """Whether the record, given whole, holds the name of this receipt: whether the
    publication it stood for was cancelled. Only a whole line counts, so a line that
    a writer left unfinished when it died says nothing."""
    return b"\n" + name.encode("ascii") + b"\n" in data


def voided_in(read: Callable[[int], bytes], name: str) -> bool:
    """The same of a record that is read a block at a time, from its beginning: it
    is not held in memory whole, however long it is. `read`: as of a file."""
    wanted = b"\n" + name.encode("ascii") + b"\n"
    kept = b""
    while True:
        block = read(VOIDED_BLOCK)
        if not block:
            return False
        if wanted in kept + block:
            return True
        kept = (kept + block)[1 - len(wanted):]


def voided_among(lines: Iterable[bytes], names: Iterable[str]) -> Set[str]:
    """Of some names of receipts, those the record holds. `lines`: the lines of the
    record, each with its end, as a file that is read gives them: the record is gone
    through once, whatever the number of names that are asked for."""
    wanted = dict((name.encode("ascii") + b"\n", name) for name in names)
    return set(wanted[line] for line in lines if line in wanted)


def voided_lines(names: Iterable[str], last: bytes) -> bytes:
    """What is added at the end of the record so that it holds these names of
    receipts as well. `last`: the last byte of the record as it is, nothing when
    there is no record yet or an empty one. A new record begins with an empty line.
    One whose last writer died in the middle of a name has that piece closed with a
    letter no name has, so that it is not read as the name of a receipt."""
    start = b"\n" if not last else b"" if last == b"\n" else _TORN
    return start + b"".join(name.encode("ascii") + b"\n" for name in sorted(set(names)))
