"""The commit record of an index: which segments are part of it.

    <index>/commit.<number>-<identity>    twelve digits, then the identity of the index
                                          (`"uid"` in its settings); the newest one for
                                          this index counts

The name of a record says which creation of the index it is for. An index that is
deleted and created again under its name is another index with another identity, and
its records have other names, whatever their numbers: a machine that kept its listing of
the old index asks for a record by its name before it reads by that listing again
(`IndexBucket._unchanged`), and finds it gone. A record of an index from before indexes
had an identity, and one written before names carried it, has the number alone.

A record names every segment that is part of the index, with its size, and the segments
that are no longer part of it and may still be stored (`removed`): what a merge or a
deletion replaced, and what retention took away. It is written by whoever rewrites the
index (a merge, a deletion, retention), with the lock held, and it is what makes a
rewrite count. A deletion is one record, whatever number of segments it rewrites:

- A segment that replaces others (it names them in `replaces`) is part of the index
  only when a record names it. Until then the segments it would replace are read. A
  rewrite whose upload arrives late, after its writer gave up or lost the lease, is
  therefore never read, and neither brings back what was deleted since nor stores
  events a second time.
- A record is written with a write that only succeeds when no object of that name
  exists, and its number is one more than the record the rewrite started from. Of two
  writers that both believe they may rewrite the index, the one that publishes first
  wins; the other finds its number taken, and nothing it wrote is part of the index.
- A segment a record names has to be there. When it is not, the index is damaged and a
  search fails; before records, it answered with the events of the segments that were
  left and called the count exact.
- A segment a record lists as removed is not read, whatever else says of it.

Segments of new events are not written with the lock, so that any number of writers can
add to an index: such a segment (it replaces nothing) is part of the index from the
moment its receipt is stored (`receipt.py`), and a receipt whose segment is not there
means the index is damaged, as a record does. The next record names the segment
(`IndexFolder.seal`) and its receipt goes: in a folder that is the call that stored it,
in a bucket a minute later.

The first record of an index, which names no segment, is written when the index is
created, before its settings (`IndexFolder.start`), and the settings say that the index
goes by records. Such an index always has one: when none is stored it was lost, and
the index is not read by guessing. An index from before there were records has none
and its settings do not say so: it is read by what its segments say of each other, as
it always was, until its first rewrite or seal writes a record.
"""

from __future__ import annotations

import hashlib
import json
import re
import zlib
from typing import Any, Dict, Iterable, Optional, Tuple

__all__ = ["Commit", "PREFIX", "name_of", "number_of", "parts_of", "tag_of", "after"]

PREFIX = "commit."
MAGIC = b"TGCOMMIT1\n"
VERSION = 1
_DIGITS = 12
_TAG = re.compile(r"[0-9A-Za-z]{1,64}\Z")


def tag_of(uid: Optional[str]) -> str:
    """The identity of an index as the names of its objects carry it: the identity
    itself, which is letters and digits (`ChunkEngine.create_index` makes sixteen
    hexadecimal digits), or a digest of one in another form. "" for an index that has
    none."""
    if not uid:
        return ""
    if _TAG.match(uid):
        return uid
    return hashlib.sha256(uid.encode("utf-8")).hexdigest()[:16]


def name_of(number: int, uid: Optional[str] = None) -> str:
    """The name of the record with this number of the index with this identity."""
    tag = tag_of(uid)
    return "%s%0*d%s" % (PREFIX, _DIGITS, number, "-" + tag if tag else "")


def parts_of(name: str) -> Optional[Tuple[int, str]]:
    """The number in the name of a record and the identity it carries (`tag_of`), ""
    when it carries none; None for any other name."""
    if not name.startswith(PREFIX):
        return None
    rest = name[len(PREFIX):]
    digits, tag = rest[:_DIGITS], rest[_DIGITS:]
    if len(digits) != _DIGITS or not all(letter in "0123456789" for letter in digits):
        return None
    if tag and (tag[0] != "-" or not _TAG.match(tag[1:])):
        return None
    return int(digits), tag[1:]


def number_of(name: str) -> Optional[int]:
    """The number in the name of a record; None for any other name."""
    found = parts_of(name)
    return None if found is None else found[0]


def after(name: str) -> str:
    """The name the next record of the same index has, given the name of one."""
    found = parts_of(name)
    if found is None:
        raise ValueError("not the name of a commit record: %r" % (name,))
    return "%s%0*d%s" % (PREFIX, _DIGITS, found[0] + 1, "-" + found[1] if found[1] else "")


class Commit(object):
    """One record.

    number: one more than the record before it; the first is 1.
    index: the identity of the index it is for (`"uid"` in the settings); None for an
        index made before indexes had one.
    segments: `{segment id: size in bytes}` of every segment that is part of the index.
    removed: ids of segments that are not part of it any more and were still stored
        when the record was written.
    written, by: when and by which process, for the person who looks at it.
    """

    __slots__ = ("number", "index", "segments", "removed", "written", "by")

    def __init__(self, number: int, index: Optional[str], segments: Dict[str, int],
                 removed: Iterable[str] = (), written: float = 0.0, by: str = "") -> None:
        self.number = int(number)
        self.index = index
        self.segments = dict(segments)
        self.removed = frozenset(removed)
        self.written = float(written)
        self.by = by

    def pack(self) -> bytes:
        body = {"v": VERSION, "number": self.number, "index": self.index,
                "segments": self.segments, "removed": sorted(self.removed),
                "written": self.written, "by": self.by}
        text = json.dumps(body, sort_keys=True, separators=(",", ":"))
        return MAGIC + zlib.compress(text.encode("utf-8"), 6)

    @classmethod
    def read(cls, data: bytes) -> "Commit":
        """The record in these bytes. ValueError when they are not one this code reads;
        the checksum of the compression notices bytes that were damaged."""
        if bytes(data[:len(MAGIC)]) != MAGIC:
            raise ValueError("not a commit record")
        try:
            body: Any = json.loads(zlib.decompress(bytes(data[len(MAGIC):])).decode("utf-8"))
        except (zlib.error, UnicodeDecodeError, ValueError) as err:
            raise ValueError("the commit record is damaged: %s" % (err,))
        if not isinstance(body, dict) or body.get("v") != VERSION:
            raise ValueError("commit record version %r" % (
                body.get("v") if isinstance(body, dict) else None,))
        number, index = body.get("number"), body.get("index")
        segments, removed = body.get("segments"), body.get("removed")
        if isinstance(number, bool) or not isinstance(number, int) or number < 1 \
                or not (index is None or isinstance(index, str)) \
                or not isinstance(segments, dict) or not isinstance(removed, list) \
                or not all(isinstance(key, str) and isinstance(size, int)
                           and not isinstance(size, bool) for key, size in segments.items()) \
                or not all(isinstance(item, str) for item in removed):
            raise ValueError("the commit record does not say what one says")
        written = body.get("written")
        return cls(number, index or None, segments, removed,
                   written if isinstance(written, (int, float)) else 0.0,
                   str(body.get("by") or ""))
