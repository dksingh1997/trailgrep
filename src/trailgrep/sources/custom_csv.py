"""Any CSV logs with a header row (`custom:csv`). No normalization."""

from __future__ import annotations

from typing import Any, Dict, Tuple

from . import SourceType, register

SETUP = """\
1. Put your CSV files in an S3 bucket or a local folder that Trailgrep can read. The first
   row of each file must be the header; its column names become the field names.
2. In Trailgrep add a source of type `custom:csv` with the bucket, a prefix and optionally
   a key pattern.
3. Tell Trailgrep which column holds the event time. It tries `timestamp`, `time`, `date`
   and `datetime` on its own; if none is found, the time of ingest is used.
4. Every value is read as text. No fields are normalized for custom sources.
"""

# Rows as the CSV reader produces them: header names as keys, every value a string.
SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "timestamp": "2026-12-20T10:46:00Z",
        "badge_id": "B-10482",
        "door": "server-room-2",
        "result": "granted",
        "employee": "alice@example.com",
    },
    {
        "timestamp": "2026-12-20T10:46:41Z",
        "badge_id": "B-99017",
        "door": "server-room-2",
        "result": "denied",
        "employee": "",
    },
)

SOURCE = register(SourceType(
    id="custom:csv",
    title="Custom CSV logs",
    category="custom",
    connection=("s3",),
    default_format="csv",
    timestamp_paths=("timestamp", "time", "date", "datetime"),
    normalize=None,
    setup=SETUP,
    samples=SAMPLES,
))
