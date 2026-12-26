"""Any JSON logs (`custom:json`). Events are stored as they are, with no normalization."""

from __future__ import annotations

from typing import Any, Dict, Tuple

from . import SourceType, register

SETUP = """\
1. Put your logs where Trailgrep can read them: an S3 bucket or a local folder, as files
   of JSON. One object per line is best; a file holding one JSON array, or objects
   written back to back, also works when you choose that format. Or post JSON to a
   Trailgrep push receiver.
2. In Trailgrep add a source of type `custom:json`. For S3, give the bucket, a prefix and
   optionally a key pattern so that only the files you mean are read.
3. Tell Trailgrep which field holds the event time. It tries `timestamp`, `time`,
   `@timestamp`, `ts`, `eventTime` and `date` on its own; if none is found, the time of
   ingest is used.
4. No fields are normalized for custom sources. Every field is still searchable under
   its own name.
"""

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "timestamp": "2026-12-20T10:45:00.250Z",
        "level": "info",
        "service": "billing-api",
        "message": "invoice created",
        "request": {"method": "POST", "path": "/v1/invoices", "status": 201, "duration_ms": 48},
        "user": "alice@example.com",
        "client_ip": "198.51.100.24",
    },
    {
        "timestamp": "2026-12-20T10:45:02.913Z",
        "level": "error",
        "service": "billing-api",
        "message": "payment provider timeout",
        "request": {"method": "POST", "path": "/v1/payments", "status": 504, "duration_ms": 30012},
        "error": {"type": "UpstreamTimeout", "retryable": True},
        "tags": ["payments", "upstream"],
        "client_ip": "203.0.113.80",
    },
)

SOURCE = register(SourceType(
    id="custom:json",
    title="Custom JSON logs",
    category="custom",
    connection=("s3", "push"),
    default_format="jsonl",
    timestamp_paths=("timestamp", "time", "@timestamp", "ts", "eventTime", "date"),
    normalize=None,
    setup=SETUP,
    samples=SAMPLES,
))
