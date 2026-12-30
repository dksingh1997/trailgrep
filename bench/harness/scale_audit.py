"""Compare a quiescent scale index with the independent pre-ingest reference.

The oracle contains one SHA-256 of the canonical JSON envelope per input ordinal.
We hash each stored event again, including its complete payload, and check its
source file and position. Compaction can change physical order. A disk-backed
bitmap detects duplicate IDs across chunks and segments without a per-row set.

The scanner needs one decoded chunk, normal segment and source-file metadata,
and fixed page caches. Scratch space is at most one bit per expected row rounded
up to bytes. Keep the oracle on local disk and out of the writer prefix.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import tempfile
import time
from collections import OrderedDict
from functools import lru_cache
from pathlib import Path
from typing import Any, BinaryIO, Optional

from trailgrep.core.timeutil import event_id
from trailgrep.engine import open_engine
from trailgrep.engine.chunk.rows import ID_PLACE

from .scale_data import load_manifest

_PAGE = 65536
_PAGES = 64
_DIGEST = 32
_METADATA = frozenset(("_file", "_id", "_time", "_ingest_time", "_type", "_long"))


class _Seen:
    """Bit pages are written only on eviction. No full bitmap scan is needed."""

    def __init__(self, stream: BinaryIO, count: int) -> None:
        self.stream = stream
        self.size = (count + 7) // 8
        self.stream.truncate(self.size)
        self.pages: OrderedDict[int, bytearray] = OrderedDict()

    def add(self, identity: int) -> bool:
        """Return True the first time this identity appears."""
        num, pos = divmod(identity >> 3, _PAGE)
        page = self.pages.get(num)
        if page is None:
            if len(self.pages) == _PAGES:
                victim, data = self.pages.popitem(last=False)
                self.stream.seek(victim * _PAGE)
                if self.stream.write(data) != len(data):
                    raise IOError("Short write to the audit bitmap")
            start = num * _PAGE
            size = min(_PAGE, self.size - start)
            self.stream.seek(start)
            page = bytearray(self.stream.read(size))
            if len(page) != size:
                raise IOError("Short read from the audit bitmap")
            self.pages[num] = page
        else:
            self.pages.move_to_end(num)
        bit = 1 << (identity & 7)
        if page[pos] & bit:
            return False
        page[pos] |= bit
        return True


def _check_hashes(stream: BinaryIO, manifest: dict) -> None:
    if os.fstat(stream.fileno()).st_size != manifest["rows"] * _DIGEST:
        raise ValueError("Incorrect number of reference hashes")
    digest = hashlib.sha256()
    for block in iter(lambda: stream.read(1 << 20), b""):
        digest.update(block)
    if digest.hexdigest() != manifest["hashes_sha256"]:
        raise ValueError("Reference hash file checksum mismatch")


def _fingerprint(row: dict) -> bytes:
    # Deliberately independent of the generator. Remove only engine envelope
    # metadata, including its private compression fields. Nested fields stay.
    event = {k: v for k, v in row.items() if k not in _METADATA and not k.startswith("\0")}
    body = json.dumps(event, ensure_ascii=False, sort_keys=True,
                      allow_nan=False, separators=(",", ":"))
    return hashlib.sha256(body.encode("utf-8")).digest()


def _origin_matches(row: dict, identity: int, ranges: dict) -> bool:
    key = row.get("_file")
    interval = ranges.get(key) if isinstance(key, str) else None
    if interval is None or not interval[0] <= identity < interval[1]:
        return False
    ordinal = identity - interval[0]
    # The codec may store a source ordinal in place of the materialized _id.
    if ID_PLACE in row:
        return type(row[ID_PLACE]) is int and row[ID_PLACE] == ordinal
    return row.get("_id") == event_id(key, ordinal)


def _scan(engine: Any, index: str, manifest: dict, hashes: BinaryIO, seen: _Seen) -> dict:
    @lru_cache(maxsize=_PAGES)
    def digest_page(num: int) -> bytes:
        hashes.seek(num * _PAGE)
        return hashes.read(_PAGE)

    expected = manifest["rows"]
    ranges = {f["key"]: (f["start"], f["start"] + f["rows"]) for f in manifest["files"]}
    events = unique = duplicates = changed = bad_origin = chunks = 0
    folder = engine._folder(index)
    view = folder.read_view()
    unresolved = sum(1 for part in view.unacked if view.doubted or folder.missing_receipt(part))
    segments = view.live()
    for segment in segments:
        for number, info in enumerate(segment.chunks):
            if not info.length and not info.rows:
                continue
            chunk = engine.formats.decode(segment.chunk_bytes(number))
            rows = chunk.rows()
            if len(rows) != info.rows:
                raise ValueError("Decoded chunk count differs from segment metadata")
            chunks += 1
            for row in rows:
                events += 1
                identity = row.get("lab_id")
                if type(identity) is not int or not 0 <= identity < expected:
                    continue
                if seen.add(identity):
                    unique += 1
                else:
                    duplicates += 1
                page, offset = divmod(identity * _DIGEST, _PAGE)
                wanted = digest_page(page)[offset:offset + _DIGEST]
                if len(wanted) != _DIGEST:
                    raise IOError("Short read from the reference hash file")
                if not _origin_matches(row, identity, ranges):
                    bad_origin += 1
                if (_fingerprint(row) != wanted or row.get("_type") != "custom:json"
                        or row.get("_time") != row.get("@timestamp")):
                    changed += 1
            del rows, chunk

    return {"ok": events == unique == expected and not (changed or bad_origin or unresolved),
            "expected": expected, "events": events, "missing": expected - unique,
            "extra": events - unique, "duplicates": duplicates, "changed": changed,
            "wrong_origin": bad_origin, "segments": len(segments), "chunks": chunks,
            "unresolved": unresolved, "manifest_sha256": manifest["manifest_sha256"],
            "hashes_sha256": manifest["hashes_sha256"]}


def audit(engine_url: str, index: str, oracle: Path, scratch: Optional[Path] = None) -> dict:
    """Read all live chunks. Extra rows include repeated IDs. Fail closed on I/O errors."""
    start = time.monotonic()
    oracle = Path(oracle)
    manifest = load_manifest(oracle)
    if type(manifest["rows"]) is not int or manifest["rows"] <= 0:
        raise ValueError("Expected a nonempty input reference")
    with (oracle / "hashes.bin").open("rb") as hashes, tempfile.TemporaryFile(dir=scratch) as bits:
        before = os.fstat(hashes.fileno())
        _check_hashes(hashes, manifest)
        seen = _Seen(bits, manifest["rows"])
        engine = open_engine("chunk", engine_url, scan_workers=0)
        try:
            result = _scan(engine, index, manifest, hashes, seen)
        finally:
            engine.close()
        after = (oracle / "hashes.bin").stat()
        if (not os.path.samestat(before, after) or before.st_size != after.st_size
                or before.st_mtime_ns != after.st_mtime_ns):
            raise ValueError("Reference hash file changed during verification")
    result["seconds"] = round(time.monotonic() - start, 3)
    return result


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-url", required=True)
    parser.add_argument("--index", required=True)
    parser.add_argument("--oracle", type=Path, required=True)
    parser.add_argument("--scratch", type=Path, help="private local directory for the bitmap")
    args = parser.parse_args(argv)
    try:
        result = audit(**vars(args))
    except Exception as exc:
        # Provider diagnostics and invalid input can include secrets and raw payloads.
        print(json.dumps({"ok": False, "error": type(exc).__name__}))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
