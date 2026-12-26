"""Limits an administrator may change: the workspace setting named `query`.

    PUT the setting `query` with {"export_max_rows": 500000, "job_ttl_seconds": 7200}

A key that is missing, or whose value is not a whole number above zero, keeps its default.
The setting is read on each use, so a change applies to the next request.
"""

from typing import Any, Dict

SETTING = "query"

DEFAULTS = {
    "export_max_rows": 100000,    # most rows one export streams
    "job_max_rows": 100000,       # most rows a query job keeps
    "job_ttl_seconds": 3600,      # how long a finished job and its rows are kept
    "history_per_user": 200,      # how many recent queries are remembered per caller
}  # type: Dict[str, int]


def load(app: Any) -> Dict[str, int]:
    found = dict(DEFAULTS)
    stored = app.store.get_setting(SETTING, None)
    if isinstance(stored, dict):
        for name in DEFAULTS:
            value = stored.get(name)
            if isinstance(value, int) and not isinstance(value, bool) and value > 0:
                found[name] = value
    return found
