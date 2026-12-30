"""Query results kept for paging.

    result_id = cache.put(owner, records, columns, meta, scope=mark)    # "res_3f9a..."
    entry = cache.get(owner, result_id, scope=mark)       # None when gone or not theirs

`run_query` answers with a summary and a `result_id`; the agent then reads the rows it
needs with `fetch_results`. The protocol has no sessions, so the id is an explicit handle
the agent passes back. A handle is a name, not a capability: every read checks that the
caller who asks is the caller who ran the query. Entries expire after `ttl` seconds and
the cache holds a bounded number of rows in total, oldest results dropped first.

The rows were produced by `app.query` under the caller's data scope of that moment, so
paging through them cannot show more than the query was allowed to return then. The
caller's roles can change while the rows are kept. `scope` is the mark of the data scope
a call reads under (`ToolContext.scope_mark`): a result is given back only to a call
whose mark is the one it was kept with. When the owner asks under another scope the rows
are dropped, so they are not there either if the first scope comes back; the query is
run again. Tools reach the cache through `ctx.keep` and `ctx.kept`, which pass the mark.
"""

import secrets
import threading
from collections import OrderedDict
from typing import Any, Callable, Dict, List, Optional, Sequence

__all__ = ["ResultCache", "StoredResult", "TTL_SECONDS", "MAX_ROWS_PER_RESULT"]

TTL_SECONDS = 1800
MAX_RESULTS = 200
MAX_TOTAL_ROWS = 200000
#: Rows of one query that are kept. `run_query` reports when the result had more.
MAX_ROWS_PER_RESULT = 5000


class StoredResult(object):
    __slots__ = ("id", "owner", "scope", "records", "columns", "meta", "query", "start",
                 "end", "is_table", "created", "expires")

    def __init__(self, result_id: str, owner: str, records: List[Dict[str, Any]],
                 columns: List[str], meta: Dict[str, Any], query: str, start: Any, end: Any,
                 is_table: bool, created: float, expires: float,
                 scope: Optional[str] = None):
        self.id = result_id
        self.owner = owner
        #: The mark of the data scope the records were read under; None when the caller
        #: that kept them has none to tell.
        self.scope = scope
        self.records = records
        self.columns = columns
        self.meta = meta
        self.query = query
        self.start = start
        self.end = end
        self.is_table = is_table
        self.created = created
        self.expires = expires


class ResultCache(object):
    def __init__(self, now: Callable[[], float], ttl: float = TTL_SECONDS,
                 max_results: int = MAX_RESULTS, max_rows: int = MAX_TOTAL_ROWS):
        self._now = now
        self.ttl = ttl
        self.max_results = max_results
        self.max_rows = max_rows
        self._entries = OrderedDict()  # type: OrderedDict
        self._rows = 0
        self._lock = threading.Lock()

    def __len__(self) -> int:
        return len(self._entries)

    def _drop(self, result_id: str) -> None:
        entry = self._entries.pop(result_id, None)
        if entry is not None:
            self._rows -= len(entry.records)

    def _sweep(self, now: float) -> None:
        for result_id in [key for key, entry in self._entries.items() if entry.expires <= now]:
            self._drop(result_id)
        while self._entries and (len(self._entries) > self.max_results
                                 or self._rows > self.max_rows):
            self._drop(next(iter(self._entries)))

    def put(self, owner: str, records: Sequence[Dict[str, Any]], columns: Sequence[str],
            meta: Optional[Dict[str, Any]] = None, query: str = "", start: Any = None,
            end: Any = None, is_table: bool = False, scope: Optional[str] = None) -> str:
        now = self._now()
        kept = list(records)[:MAX_ROWS_PER_RESULT]
        result_id = "res_" + secrets.token_hex(8)
        entry = StoredResult(result_id, owner, kept, list(columns), dict(meta or {}), query,
                             start, end, is_table, now, now + self.ttl, scope)
        with self._lock:
            self._entries[result_id] = entry
            self._rows += len(kept)
            self._sweep(now)
        return result_id

    def get(self, owner: str, result_id: Any, scope: Optional[str] = None
            ) -> Optional[StoredResult]:
        """The stored result, or None when it expired, never existed, belongs to another
        caller or was read under another data scope than `scope`. The cases are not told
        apart, so an id cannot be probed. A result its owner asks for under another
        scope is dropped: the rows are not kept for a scope that may come back."""
        if not isinstance(result_id, str):
            return None
        now = self._now()
        with self._lock:
            self._sweep(now)
            entry = self._entries.get(result_id)
            if entry is None or entry.owner != owner:
                return None
            if entry.scope != scope:
                self._drop(result_id)
                return None
            return entry
