"""Where analyst runs are kept: the store kind `agent_runs`.

A run record holds what was asked, every tool call with the queries it ran, the token
counts and the result. It is written once, when the run ends. The audit log gets its own
entry for every run (see `service.py`); this record is what the API returns.

The kind is declared in `trailgrep.store.kinds`. A store opened before that
declaration existed gets the table on first use.
"""

import threading
from typing import Any, Dict, List, Optional, Tuple

__all__ = ["RunStore", "KIND", "MemoryRuns"]

KIND = "agent_runs"
_INDEXED = ("kind", "owner", "target")
_LOCK = threading.Lock()


def _register() -> None:
    from trailgrep.store import KINDS, KindSpec, register
    if KIND not in KINDS:  # an older store package
        register(KindSpec(KIND, "arun", "agent_run", audit=False, indexed=_INDEXED,
                          label="kind"))


class RunStore(object):
    """Runs in the metadata store."""

    def __init__(self, store: Any):
        self.store = store
        self._ready = False

    def _ensure(self) -> None:
        if self._ready:
            return
        with _LOCK:
            _register()
            from trailgrep.store.schema import create_kind_table
            with self.store.transaction() as conn:
                create_kind_table(conn, KIND, _INDEXED)
            self._ready = True

    def save(self, body: Dict[str, Any], actor: Any = None) -> str:
        self._ensure()
        return self.store.create(KIND, body, actor=actor).id

    def get(self, run_id: str) -> Optional[Dict[str, Any]]:
        self._ensure()
        record = self.store.find(KIND, run_id)
        if record is None:
            return None
        return dict(record.body, id=record.id, created_at=record.created_at)

    def list(self, owner: Optional[str] = None, kind: Optional[str] = None,
             target: Optional[str] = None, limit: int = 50, cursor: Optional[str] = None
             ) -> Tuple[List[Dict[str, Any]], Optional[str]]:
        self._ensure()
        filters = {}  # type: Dict[str, Any]
        for name, value in (("owner", owner), ("kind", kind), ("target", target)):
            if value:
                filters[name] = value
        page = self.store.list(KIND, filters or None, limit=limit, cursor=cursor, order="desc")
        return ([dict(record.body, id=record.id, created_at=record.created_at)
                 for record in page.items], page.next_cursor)


class MemoryRuns(object):
    """Runs kept in memory, for an app without a store. Same methods."""

    def __init__(self) -> None:
        self._items = []  # type: List[Dict[str, Any]]

    def save(self, body: Dict[str, Any], actor: Any = None) -> str:
        run_id = "arun_%06d" % (len(self._items) + 1)
        self._items.append(dict(body, id=run_id, created_at=body.get("started_at")))
        return run_id

    def get(self, run_id: str) -> Optional[Dict[str, Any]]:
        for item in self._items:
            if item["id"] == run_id:
                return dict(item)
        return None

    def list(self, owner: Optional[str] = None, kind: Optional[str] = None,
             target: Optional[str] = None, limit: int = 50, cursor: Optional[str] = None
             ) -> Tuple[List[Dict[str, Any]], Optional[str]]:
        found = [dict(item) for item in reversed(self._items)
                 if (not owner or item.get("owner") == owner)
                 and (not kind or item.get("kind") == kind)
                 and (not target or item.get("target") == target)]
        return found[:limit], None
