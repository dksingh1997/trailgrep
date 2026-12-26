"""The three built-in indexes and how a query names them.

A query writes `_index=_audit`, `_index=_usage` or `_index=_detections`. The engine holds
them as `trailgrep-audit`, `trailgrep-usage` and `trailgrep-detections`. Reading one needs a
permission, never an index pattern on a role:

    found = resolve_index("_audit")
    found.index          # "audit": the name `engine.search` and `engine.ingest` take
    found.engine_index   # "trailgrep-audit": the index id inside the engine
    found.permission     # "audit:read"

The query layer and the API call `resolve_index` for every index name a caller wrote. It
returns None for a name that is not a built-in index.
"""

from typing import Dict, List, NamedTuple, Optional

from trailgrep.auth.permissions import SYSTEM_INDEX_PERMISSIONS
from trailgrep.engine import INDEX_PREFIX

AUDIT = "audit"
USAGE = "usage"
DETECTIONS = "detections"

AUDIT_TYPE = "trailgrep:audit"
USAGE_TYPE = "trailgrep:usage"
DETECTION_TYPE = "trailgrep:detection"


class SystemIndex(NamedTuple):
    """One built-in index.

    query_name: what a query writes after `_index=` (`_audit`).
    index: the Trailgrep index name the engine client takes (`audit`).
    engine_index: the index id inside the engine (`trailgrep-audit`).
    permission: the permission a caller needs to read it.
    event_type: the `_type` of every event in it.
    """
    query_name: str
    index: str
    engine_index: str
    permission: str
    event_type: str


def _entry(index: str, event_type: str) -> SystemIndex:
    query_name = "_" + index
    return SystemIndex(query_name, index, INDEX_PREFIX + index,
                       SYSTEM_INDEX_PERMISSIONS[query_name], event_type)


SYSTEM_INDEXES = (
    _entry(AUDIT, AUDIT_TYPE),
    _entry(USAGE, USAGE_TYPE),
    _entry(DETECTIONS, DETECTION_TYPE),
)

#: Index names a user index may not take, because the engine id would collide.
RESERVED_INDEX_NAMES = tuple(entry.index for entry in SYSTEM_INDEXES)

_BY_NAME = {}  # type: Dict[str, SystemIndex]
for _item in SYSTEM_INDEXES:
    _BY_NAME[_item.query_name] = _item
    _BY_NAME[_item.index] = _item
    _BY_NAME[_item.engine_index] = _item


def resolve_index(name: object) -> Optional[SystemIndex]:
    """The built-in index a name refers to, or None when it is an ordinary index.

    Accepts the query name (`_audit`), the Trailgrep index name (`audit`) and the engine
    index id (`trailgrep-audit`), so a caller can also ask "is this engine index one of
    ours?" when it lists what the engine holds.
    """
    if not isinstance(name, str):
        return None
    return _BY_NAME.get(name)


def is_system_index(name: object) -> bool:
    return resolve_index(name) is not None


def system_index_names() -> List[str]:
    """The query names, in a fixed order: `_audit`, `_usage`, `_detections`."""
    return [entry.query_name for entry in SYSTEM_INDEXES]
