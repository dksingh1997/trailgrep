"""Any line-based text logs (`custom:text`). No normalization."""

from __future__ import annotations

from typing import Any, Dict, Tuple

from . import SourceType, register

SETUP = """\
1. Put your log files in an S3 bucket or a local folder that Trailgrep can read. Each line
   becomes one event with the line in its `message` field.
2. In Trailgrep add a source of type `custom:text` with the bucket, a prefix and
   optionally a key pattern.
3. Text lines have no named time field, so events are stamped with the time of ingest
   unless you add a transformation that extracts a time from the line.
4. Every word in the line is searchable. No fields are normalized for custom sources.
"""

# Lines as the text reader produces them: one event per line, under `message`.
SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "message": "Dec 20 10:47:03 bastion-01 sshd[20417]: Accepted publickey for alice "
                   "from 198.51.100.24 port 51822 ssh2: ED25519 "
                   "SHA256:ExampleKeyFingerprintNotReal0000000000000000"
    },
    {
        "message": "Dec 20 10:47:19 bastion-01 sshd[20431]: Failed password for invalid user "
                   "admin from 203.0.113.80 port 44321 ssh2"
    },
)

SOURCE = register(SourceType(
    id="custom:text",
    title="Custom text logs",
    category="custom",
    connection=("s3",),
    default_format="text",
    timestamp_paths=(),
    normalize=None,
    setup=SETUP,
    samples=SAMPLES,
))
