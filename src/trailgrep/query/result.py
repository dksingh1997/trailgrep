"""The result of running a query or a list of stages."""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


def new_meta() -> Dict[str, Any]:
    """The meta of a result nobody has filled in yet. `more` (matching events remain
    beyond the ones returned) and `engine_queries` (requests made to the engine) start as
    False and 0, so a result built without the executor has them too. Whoever builds one
    sets `more` to what is true of it."""
    return {
        "exact": True,
        "pushdown": False,
        "approximate": False,
        "partial": False,
        "more": False,
        "matched": 0,
        "scanned": 0,
        "engine_queries": 0,
        "engine_ms": 0,
        "total_ms": 0,
        "notes": [],
    }


@dataclass
class Result:
    """Either a table (columns and rows) or a list of events, never both.

    An event query sets `events` and leaves `columns` and `rows` as None. Any query with a
    transforming stage sets `columns` and `rows` and leaves `events` as None.

    `meta` starts as `new_meta()`. A result of `trailgrep.query.execute.execute` also has
    `meta["more"]`: there are, or may be, further matching events beyond the ones returned
    (the limit was reached with hits left unread, or `max_scan` stopped the read; then
    `partial` is set as well). When `more` is true and `exact` is false, `matched` is the
    number of matching events read so far, not the total. When a `head` stopped the read
    with hits left unchecked, the result is whole and `more` is false: `matched` is then
    None and `meta["at_least"]`, which no other result has, is that number. So a number
    in `matched` without `more` is always the total. `meta["engine_queries"]` counts
    the requests made to the engine.

    `cursor` is where a read of events stopped: the engine's sort values of the last hit
    it read. `execute(..., after=cursor)` with the same query, range and indexes returns
    the events that follow, so a caller can read past the most events one call returns
    without losing or repeating one, however many share a timestamp. It is None for a
    table, for a read that came to the end of the hits, and when the engine gives no
    tie-breaker. It is not in `to_dict()`: a client never sees it.
    """

    columns: Optional[List[str]] = None
    rows: Optional[List[List[Any]]] = None
    events: Optional[List[Dict[str, Any]]] = None
    meta: Dict[str, Any] = field(default_factory=new_meta)
    cursor: Any = field(default=None, compare=False, repr=False)

    @property
    def is_table(self) -> bool:
        return self.columns is not None

    def records(self) -> List[Dict[str, Any]]:
        """Rows as dicts keyed by column name, or the events themselves."""
        if self.columns is None:
            return list(self.events or [])
        return [dict(zip(self.columns, row)) for row in (self.rows or [])]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "columns": self.columns,
            "rows": self.rows,
            "events": self.events,
            "meta": self.meta,
        }
