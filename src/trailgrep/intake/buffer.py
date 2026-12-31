"""The lines a listener has taken in and not stored yet: a queue with a hard bound.

A listener's socket threads put lines in; the flusher takes them out in batches and
writes each batch to object storage. When storage is slow or down the queue fills, and
it never grows past its bound: `offer` then says no. What the listener does with a no
is its business (UDP drops and counts, TCP stops reading until `wait_room` says go).

A batch leaves the queue only after it was stored (`peek`, store, `drop`), so a failed
write keeps the lines for the next try.

Two ways in pass the bound, and neither is for a line that arrives: `restore` puts back
the lines a listener kept on disk when it last stopped (`trailgrep.intake.spool`), and
`force` takes the lines its connections had read when it stops.
"""

from __future__ import annotations

import threading
from collections import deque
from typing import Any, Deque, List, Sequence, Tuple

MAX_LINES = 20000
MAX_BYTES = 16 * 1024 * 1024


class LineBuffer(object):
    def __init__(self, max_lines: int = MAX_LINES, max_bytes: int = MAX_BYTES):
        self.max_lines = int(max_lines)
        self.max_bytes = int(max_bytes)
        self._items: Deque[Tuple[Any, int]] = deque()
        self._bytes = 0
        self._room = threading.Condition()

    def __len__(self) -> int:
        return len(self._items)

    @property
    def size(self) -> int:
        """Bytes held."""
        return self._bytes

    def _fits(self, size: int) -> bool:
        # An empty queue takes anything, so one line larger than the bound cannot
        # wedge a TCP sender for ever.
        return not self._items or (len(self._items) < self.max_lines
                                   and self._bytes + size <= self.max_bytes)

    def offer(self, item: Any, size: int) -> bool:
        """Add one line of `size` bytes. False, and nothing added, when it is full."""
        with self._room:
            if not self._fits(size):
                return False
            self._items.append((item, size))
            self._bytes += size
            return True

    def restore(self, items: Sequence[Tuple[Any, int]]) -> None:
        """Put lines back at the front, oldest first, each with its size: the lines a
        listener kept on disk when it last stopped. They were within the bound when
        they were kept, so they are not held to it again; a line that arrives while
        they fill the queue is told no, as always."""
        with self._room:
            for item, size in reversed(items):
                self._items.appendleft((item, size))
                self._bytes += size

    def force(self, item: Any, size: int) -> None:
        """Add one line past the bound. For a listener that has stopped: a line a
        connection had read and that waited for room is taken in, and nothing arrives
        behind it any more that the bound would have to hold back."""
        with self._room:
            self._items.append((item, size))
            self._bytes += size

    def wait_room(self, timeout: float, size: int = 1) -> bool:
        """Wait up to `timeout` seconds for space for a line of `size` bytes. True when
        there is room for it. Pass the size of the line that is waiting: a queue that
        is full by its bytes nearly always has a byte to spare, so asking for less
        than the line needs is answered yes at once, the line still does not fit, and
        the caller goes round without ever waiting."""
        with self._room:
            if not self._fits(size):
                self._room.wait(timeout)
            return self._fits(size)

    def peek(self, max_lines: int, max_bytes: float) -> List[Any]:
        """The oldest lines, up to the two limits and at least one. They stay in the
        queue until `drop`."""
        taken: List[Any] = []
        total = 0
        with self._room:
            for item, size in self._items:
                if taken and (len(taken) >= max_lines or total + size > max_bytes):
                    break
                taken.append(item)
                total += size
        return taken

    def drop(self, count: int) -> int:
        """Remove the `count` oldest lines. Returns how many were removed."""
        removed = 0
        with self._room:
            while removed < count and self._items:
                _, size = self._items.popleft()
                self._bytes -= size
                removed += 1
            self._room.notify_all()
        return removed

    def clear(self) -> int:
        return self.drop(len(self._items))


__all__ = ["LineBuffer", "MAX_BYTES", "MAX_LINES"]
