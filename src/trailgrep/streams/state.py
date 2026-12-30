"""What a stream source and its runner share: batches, positions and checkpoint storage.

A source reads ahead in memory and reports, with each batch, the position a restart
should resume from once that batch is safe. The runner calls `commit` with those
positions only after the events were written to object storage. The positions are kept
in a `StreamState`, a small key-value store; `SqliteStreamState` makes them durable.
"""

from __future__ import annotations

import os
import sqlite3
import threading
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple

from trailgrep.sqlitefile import wal_mode

try:
    from typing import Protocol
except ImportError:  # pragma: no cover
    Protocol = object  # type: ignore


class StreamBatch(object):
    """Events read from a stream, and where to resume once they are stored.

    events: the decoded events, in stream order.
    positions: checkpoint key to value. Committing them means "everything up to here
        is safe"; a batch may carry positions and no events.
    start: checkpoint key to the value the source had before it read this batch: where
        to go back to (`StreamSource.rewind`) to read the same events again. It has
        the keys of `positions`. None for a source that cannot go back.
    replay: True for a batch that was read a second time after `rewind`. Its positions
        are behind what is committed and are not committed again, and its events are
        only for whoever asked for them.
    """

    __slots__ = ("events", "positions", "start", "replay")

    def __init__(self, events: List[Dict[str, Any]], positions: Dict[str, str],
                 start: Optional[Dict[str, str]] = None, replay: bool = False):
        self.events = events
        self.positions = positions
        self.start = start
        self.replay = replay

    def __repr__(self) -> str:
        return "StreamBatch(%d events, %r%s)" % (len(self.events), self.positions,
                                                 ", replay" if self.replay else "")


class StreamSource(Protocol):
    """What `StreamRunner` needs from a Kafka or Kinesis source.

    A source may offer more, and the runner uses what is there:

    state       the `StreamState` its positions are kept in. The runner keeps there,
                beside them, what it wrote of a read that is not stored whole yet.
    gaps        a list the source adds a note to whenever it had to leave records of
                the stream unread (`gap_note`). The runner takes the notes out.
    rewind(positions, until)  read a stretch a second time: from `positions` (the
                `start` of its first batch) to `until` (the `positions` of its last).
                The batches of the stretch come with `replay` set; after it the source
                goes on where it was. False when it cannot.
    replaying   True while a stretch asked for with `rewind` is not read to its end.
    forward()   stop reading again and go on where the source was.
    """

    def poll(self) -> List[StreamBatch]:
        """Read what is available now. An empty list means the stream is idle."""

    def commit(self, positions: Dict[str, str]) -> None:
        """Durably record positions whose events are safely stored."""

    def close(self) -> None:
        """Release connections."""


def gap_note(kind: str, where: str, text: str, records: Optional[int] = None,
             **more: Any) -> Dict[str, Any]:
    """What a source writes down when it leaves records of the stream unread.

    kind: `gap` (the stream dropped them before they were read), `reset` (the stream
    was made again and the saved position is not in it) or `undecodable` (they cannot
    be turned into events). where: the partition or shard. records: how many, None when
    the stream does not say. text: one sentence for an operator.
    """
    return dict(more, kind=kind, where=where, records=records, text=text)


class StreamState(Protocol):
    """Checkpoint storage: a string-to-string map that survives restarts."""

    def get(self, key: str) -> Optional[str]:
        """The stored value, or None."""

    def put(self, key: str, value: str) -> None:
        """Store a value. It must be durable when this returns."""

    def put_many(self, items: Dict[str, str]) -> None:
        """Store several values, all or none."""

    def items(self, prefix: str = "") -> Iterator[Tuple[str, str]]:
        """Every stored `(key, value)` whose key starts with `prefix`, in key order."""

    def remove(self, keys: Iterable[str]) -> None:
        """Forget these keys. A key that is not stored is not an error."""


class MemoryStreamState(object):
    """Checkpoints held in memory. For tests and one-off runs: a restart starts over."""

    def __init__(self) -> None:
        self._data: Dict[str, str] = {}
        self._lock = threading.Lock()

    def get(self, key: str) -> Optional[str]:
        return self._data.get(key)

    def put(self, key: str, value: str) -> None:
        with self._lock:
            self._data[key] = str(value)

    def put_many(self, items: Dict[str, str]) -> None:
        with self._lock:
            self._data.update((key, str(value)) for key, value in items.items())

    def items(self, prefix: str = "") -> Iterator[Tuple[str, str]]:
        with self._lock:
            found = sorted((k, v) for k, v in self._data.items() if k.startswith(prefix))
        return iter(found)

    def remove(self, keys: Iterable[str]) -> None:
        with self._lock:
            for key in list(keys):
                self._data.pop(key, None)


#: Sorts after every character a key can hold: the end of the keys under one prefix.
_LAST = "\U0010ffff"


class SqliteStreamState(object):
    """Checkpoints in a SQLite file. Each write is committed before it returns.

    Safe to share between threads. One process should own a given file at a time; two
    processes that consume the same partitions would overwrite each other's positions.
    """

    def __init__(self, path: str):
        self.path = os.fspath(path)
        folder = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(folder, exist_ok=True)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(self.path, check_same_thread=False, timeout=30.0)
        wal_mode(self._db)
        self._db.execute("PRAGMA synchronous=FULL")
        self._db.execute("CREATE TABLE IF NOT EXISTS stream_state ("
                         "key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        self._db.commit()

    def __repr__(self) -> str:
        return "SqliteStreamState(%r)" % (self.path,)

    def get(self, key: str) -> Optional[str]:
        with self._lock:
            row = self._db.execute("SELECT value FROM stream_state WHERE key = ?",
                                   (key,)).fetchone()
        return None if row is None else row[0]

    def put(self, key: str, value: str) -> None:
        self.put_many({key: value})

    def put_many(self, items: Dict[str, str]) -> None:
        with self._lock:
            with self._db:  # one transaction: all positions or none
                self._db.executemany(
                    "INSERT OR REPLACE INTO stream_state (key, value) VALUES (?, ?)",
                    [(key, str(value)) for key, value in items.items()])

    def items(self, prefix: str = "") -> Iterator[Tuple[str, str]]:
        # Only the rows under the prefix are read: the table also holds what the
        # runners wrote down about their buffer files, which is not small.
        with self._lock:
            rows = self._db.execute(
                "SELECT key, value FROM stream_state WHERE key >= ? AND key < ? ORDER BY key",
                (prefix, prefix + _LAST)).fetchall()
        return iter([(key, value) for key, value in rows if key.startswith(prefix)])

    def remove(self, keys: Iterable[str]) -> None:
        with self._lock:
            with self._db:
                self._db.executemany("DELETE FROM stream_state WHERE key = ?",
                                     [(key,) for key in keys])

    def close(self) -> None:
        with self._lock:
            self._db.close()


__all__ = ["MemoryStreamState", "SqliteStreamState", "StreamBatch", "StreamSource",
           "StreamState", "gap_note"]
