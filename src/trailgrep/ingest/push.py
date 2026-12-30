"""Buffer events that are pushed to Trailgrep and write them to object storage.

Collectors and HTTP receivers hand events to a PushBuffer. It writes them as gzipped
newline-delimited JSON objects named

    <prefix>/<source>/<yyyy>/<mm>/<dd>/<hh>/<uuid>.ndjson.gz

(docs/spec/api.md, section 5), where an index rule picks them up like any other file.
"""

from __future__ import annotations

import gzip
import json
import re
import threading
import time
import uuid
from datetime import datetime
from typing import Any, Callable, Dict, Iterable, List, Optional

from trailgrep.core import UTC
from trailgrep.objstore import ObjectStore

MAX_BYTES = 8 * 1024 * 1024
MAX_AGE_SECONDS = 5.0
_UNSAFE = re.compile(r"[^A-Za-z0-9._-]+")


class NotWritable(ValueError):
    """An event that can never be written as a line of a buffer object, however often
    it is tried: text UTF-8 cannot hold (half of a surrogate pair), a value JSON has no
    form for, or nesting deeper than the writer goes. It says nothing about the store."""


def encode_event(event: Dict[str, Any]) -> bytes:
    """The line of a buffer object for one event, as `PushBuffer.add` writes it. Raises
    `NotWritable`, so that a caller with many events can leave that one out and hand
    the lines of the others to `PushBuffer.add_line`."""
    try:
        return json.dumps(event, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    except (ValueError, TypeError, RecursionError) as err:   # UnicodeError is a ValueError
        raise NotWritable("the event cannot be written as JSON in UTF-8 (%s)"
                          % (type(err).__name__,))


def object_key(prefix: str, source: str, when: datetime, name: Optional[str] = None) -> str:
    """Build the key of a collect buffer object.

    source: characters outside `A-Z a-z 0-9 . _ -` become `_`, so `okta:system` is
        stored under `okta_system`.
    when: decides the `<yyyy>/<mm>/<dd>/<hh>` folders, in UTC.
    name: the `<uuid>` part; a random UUID when omitted.
    """
    when = when.astimezone(UTC)
    folder = _UNSAFE.sub("_", source).strip(".") or "_"
    parts = [part for part in prefix.split("/") if part]
    parts += [folder, "%04d" % when.year, "%02d" % when.month, "%02d" % when.day,
              "%02d" % when.hour, "%s.ndjson.gz" % (name or uuid.uuid4(),)]
    return "/".join(parts)


class PushBuffer(object):
    """Collects events in memory and flushes them to the store by size or age.

    max_bytes: flush once the buffered JSON reaches this size, before compression.
    max_age: flush once the oldest buffered event has waited this many seconds.
    clock: returns the current time as epoch seconds; replaceable in tests.

    The age limit is checked whenever an event is added. Nothing runs in the background,
    so a caller with a quiet source should call `flush_if_due()` on a timer, and
    `flush()` before shutting down. Safe to use from several threads.
    """

    def __init__(self, store: ObjectStore, prefix: str, source: str,
                 max_bytes: int = MAX_BYTES, max_age: float = MAX_AGE_SECONDS,
                 clock: Callable[[], float] = time.time):
        self.store = store
        self.prefix = prefix
        self.source = source
        self.max_bytes = max_bytes
        self.max_age = max_age
        self._clock = clock
        self._lock = threading.Lock()
        self._lines: List[bytes] = []
        self._size = 0
        self._oldest = 0.0

    def __len__(self) -> int:
        """Number of events waiting to be flushed."""
        return len(self._lines)

    def add(self, event: Dict[str, Any]) -> Optional[str]:
        """Buffer one event. Returns the key of the object written, if this caused a flush."""
        line = json.dumps(event, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        return self.add_line(line)

    def add_line(self, line: bytes) -> Optional[str]:
        """Buffer one event that is already a line (`encode_event`). Returns as `add`."""
        with self._lock:
            if not self._lines:
                self._oldest = self._clock()
            self._lines.append(line)
            self._size += len(line) + 1
            if self._size >= self.max_bytes or self._is_old():
                return self._flush()
        return None

    def add_many(self, events: Iterable[Dict[str, Any]]) -> List[str]:
        """Buffer several events. Returns the keys of any objects written."""
        keys = []
        for event in events:
            key = self.add(event)
            if key:
                keys.append(key)
        return keys

    def flush_if_due(self) -> Optional[str]:
        """Flush when the oldest buffered event has passed the age limit."""
        with self._lock:
            if self._lines and self._is_old():
                return self._flush()
        return None

    def flush(self) -> Optional[str]:
        """Write everything buffered as one object. Returns its key, or None when empty."""
        with self._lock:
            return self._flush()

    def _is_old(self) -> bool:
        return self._clock() - self._oldest >= self.max_age

    def _flush(self) -> Optional[str]:
        if not self._lines:
            return None
        payload = gzip.compress(b"\n".join(self._lines) + b"\n", compresslevel=6)
        key = object_key(self.prefix, self.source, datetime.fromtimestamp(self._oldest, UTC))
        # Keep the events if the store refuses the write, so a later flush can retry.
        self.store.put(key, payload)
        self._lines = []
        self._size = 0
        return key
