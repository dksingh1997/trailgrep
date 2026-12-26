"""The table object the query layer reads, and the bounded cache behind it.

`LookupTable` is what `service[name]` returns. Making one reads no file. The rows are
read the first time `lookup` or `rows` is called, by the table reader of
`trailgrep.enrich.tables`, and are then held in the service's `TableCache` under
`(name, content version)`. A second lookup, another query and another handle for the
same version all use the same loaded table, so a table is read from disk once per
version for as long as it stays in the cache.

The cache is bounded by an estimate of the memory its tables use. When a new table
takes it over the limit, the tables used longest ago are let go. The table used last is
always kept, even when it alone is over the limit: letting it go would mean reading it
again for the next lookup.
"""

import threading
from collections import OrderedDict
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

DEFAULT_CACHE_BYTES = 1024 * 1024 * 1024
_ROW_OVERHEAD = 360     # a dict per row, plus its slot in the key index
_CELL_OVERHEAD = 56     # a str object per cell

Row = Dict[str, str]
Key = Tuple[str, str]


def estimate_memory(size_bytes: int, rows: int, columns: int) -> int:
    """About how many bytes a loaded table holds: the text of its cells, one string
    object per cell, one dict per row and one index entry per row."""
    return int(size_bytes) + int(rows) * (_ROW_OVERHEAD + _CELL_OVERHEAD * max(1, int(columns)))


class TableCache(object):
    """Loaded tables by `(name, content version)`, least recently used first out."""

    def __init__(self, max_bytes: int = DEFAULT_CACHE_BYTES) -> None:
        self.max_bytes = max(0, int(max_bytes))
        self._items = OrderedDict()  # type: OrderedDict
        self._bytes = 0
        self._lock = threading.Lock()
        self.loads = 0
        self.hits = 0
        self.evictions = 0

    def get(self, key: Key) -> Any:
        with self._lock:
            found = self._items.get(key)
            if found is None:
                return None
            self._items.move_to_end(key)
            self.hits += 1
            return found[0]

    def put(self, key: Key, table: Any, weight: int) -> None:
        with self._lock:
            old = self._items.pop(key, None)
            if old is not None:
                self._bytes -= old[1]
            self._items[key] = (table, int(weight))
            self._bytes += int(weight)
            self.loads += 1
            while self._bytes > self.max_bytes and len(self._items) > 1:
                _, (_, freed) = self._items.popitem(last=False)
                self._bytes -= freed
                self.evictions += 1

    def discard(self, name: str, keep: Optional[str] = None) -> None:
        """Let go of every loaded version of a table, except the version `keep`."""
        with self._lock:
            for key in [key for key in self._items if key[0] == name and key[1] != keep]:
                self._bytes -= self._items.pop(key)[1]

    def clear(self) -> None:
        with self._lock:
            self._items.clear()
            self._bytes = 0

    def stats(self) -> Dict[str, Any]:
        """tables: how many are loaded. bytes: their estimated memory. loads: how many
        times a table was read from disk. hits: lookups served from memory."""
        with self._lock:
            return {"tables": len(self._items), "bytes": self._bytes,
                    "max_bytes": self.max_bytes, "loads": self.loads, "hits": self.hits,
                    "evictions": self.evictions,
                    "loaded": ["%s@%s" % key for key in self._items]}


class LookupTable(object):
    """One lookup table, as the query layer sees it.

    name, columns, key (the key column), key_type (`exact`, `ci` or `cidr`), version (the
    content version), row_count, builtin. `info` is the table's metadata as the API
    returns it.

    `lookup(key)` finds a row through an index on the key column: an exact match, a
    case-insensitive match (`ci`), or for `cidr` the most specific network that contains
    the IP address. `rows()` yields every row. All values are text; empty cells are left
    out of a row.
    """

    def __init__(self, info: Dict[str, Any], load: Callable[["LookupTable"], Any]) -> None:
        self.info = info
        self.name = info["name"]  # type: str
        self.columns = list(info.get("columns") or [])  # type: List[str]
        self.key = info.get("key_column") or (self.columns[0] if self.columns else None)
        self.key_column = self.key
        self.key_type = info.get("key_type") or "exact"  # type: str
        self.version = str(info.get("content_version") or "")
        self.row_count = int(info.get("rows") or 0)
        self.builtin = bool(info.get("builtin"))
        self._load = load

    def lookup(self, key: Any) -> Optional[Row]:
        """The row whose key column matches `key`, or None."""
        if key is None or self.key is None:
            return None
        return self._load(self).lookup(key, self.key, self.key_type)

    def rows(self) -> Iterator[Row]:
        """Every row, in file order."""
        return self._load(self).rows()

    def __len__(self) -> int:
        return self.row_count

    def __bool__(self) -> bool:
        return True

    def __repr__(self) -> str:
        return "LookupTable(%s, %d rows, key %s %s)" % (self.name, self.row_count, self.key,
                                                        self.key_type)
