"""osquery scheduled query results (`osquery:results`).

`osqueryd` writes one JSON object per result to its results log. Three shapes exist, all
described in https://osquery.readthedocs.io/en/stable/deployment/logging/: an event per
added or removed row (`action` with `columns`), a snapshot (`action: "snapshot"` with a
`snapshot` array) and a batch (`diffResults` with `added` and `removed` arrays).
"""

from __future__ import annotations

from typing import Any, Dict, Tuple

from . import SourceType, register
from ._common import as_dict, dig, ecs, first, integer, ip, safe, text


def _columns(event: Dict[str, Any]) -> Dict[str, Any]:
    """The row of an event result, or the first row of a snapshot or a batch."""
    return (as_dict(event.get("columns")) or as_dict(dig(event, "snapshot", 0))
            or as_dict(dig(event, "diffResults", "added", 0))
            or as_dict(dig(event, "diffResults", "removed", 0)))


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one result to the `ecs` object.

    The columns depend on the query, so only names that osquery's own tables use are
    read: `username`/`user` and `uid`, and the address columns of `socket_events`,
    `process_open_sockets` and `logged_in_users`.
    """
    name = text(event.get("name"))
    host = first(event.get("hostIdentifier"), event.get("host_identifier"))
    if name is None and host is None:
        return {}
    row = _columns(event)
    action = text(event.get("action"))
    if action is None and isinstance(event.get("diffResults"), dict):
        action = "batch"
    remote = ip(row.get("remote_address"))
    return ecs({
        "event.action": action,
        "event.provider": "osquery",
        "user.name": first(row.get("username"), row.get("user")),
        "user.id": text(row.get("uid")),
        # `host` in logged_in_users is where the session came from.
        "source.ip": ip(row.get("local_address")) if remote else ip(row.get("host")),
        "source.port": integer(row.get("local_port")) if remote else None,
        "destination.ip": remote,
        "destination.port": integer(row.get("remote_port")) if remote else None,
        "resource.name": host,
        "resource.type": "host" if host else None,
    })


SETUP = """\
1. Run `osqueryd` with the filesystem logger (`--logger_plugin=filesystem`) and a
   schedule of queries or query packs. Results are written to
   `/var/log/osquery/osqueryd.results.log`, one JSON object per line.
2. Ship that file to S3 with the log forwarder you already run. Alternatively set
   `--logger_plugin=aws_firehose` with `--aws_firehose_stream` to have `osqueryd` send
   results to an Amazon Data Firehose stream that writes to your bucket.
3. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
4. In Trailgrep add an S3 source of type `osquery:results` with the bucket and the prefix.
5. Keep `--logger_event_type=true` (the default) so that each added or removed row is
   its own event. Snapshot and batch results are searchable too, but only their first
   row is normalized.
"""

# The three result shapes of the osquery logging page above, with unchanged values, plus
# a `socket_events` row with the columns of the osquery schema.
SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "action": "added",
        "columns": {"name": "osqueryd", "path": "/opt/osquery/bin/osqueryd", "pid": "97830"},
        "name": "processes",
        "hostIdentifier": "hostname.local",
        "calendarTime": "Wed Oct  1 00:37:30 2014 UTC",
        "unixTime": 1412123850,
        "epoch": 314159265,
        "counter": 1,
        "numerics": False,
    },
    {
        "action": "snapshot",
        "snapshot": [
            {"parent": "0", "path": "/sbin/launchd", "pid": "1"},
            {"parent": "1", "path": "/usr/sbin/syslogd", "pid": "51"},
            {"parent": "1", "path": "/usr/libexec/UserEventAgent", "pid": "52"},
            {"parent": "1", "path": "/usr/libexec/kextd", "pid": "54"},
        ],
        "name": "process_snapshot",
        "hostIdentifier": "hostname.local",
        "calendarTime": "Mon May  2 22:27:32 2016 UTC",
        "unixTime": 1462228052,
        "epoch": 314159265,
        "counter": 0,
        "numerics": False,
    },
    {
        "diffResults": {
            "added": [{"name": "osqueryd", "path": "/opt/osquery/bin/osqueryd",
                       "pid": "97830"}],
            "removed": [{"name": "osqueryd", "path": "/opt/osquery/bin/osqueryd",
                         "pid": "97650"}],
        },
        "name": "processes",
        "hostIdentifier": "hostname.local",
        "calendarTime": "Wed Oct  1 00:37:30 2014 UTC",
        "unixTime": 1412123850,
        "epoch": 314159265,
        "counter": 1,
        "numerics": False,
    },
    {
        "action": "added",
        "columns": {
            "action": "connect", "pid": "20417", "path": "/usr/bin/curl", "uid": "1000",
            "family": "2", "protocol": "6", "local_address": "10.0.1.25",
            "local_port": "51822", "remote_address": "203.0.113.80", "remote_port": "443",
            "time": "1797765600",
        },
        "name": "pack_incident-response_socket_events",
        "hostIdentifier": "web-01.example.com",
        "calendarTime": "Sun Dec 20 11:20:00 2026 UTC",
        "unixTime": 1797765600,
        "epoch": 0,
        "counter": 412,
        "numerics": False,
    },
)

SOURCE = register(SourceType(
    id="osquery:results",
    title="osquery results",
    category="endpoint",
    connection=("s3", "push"),
    default_format="jsonl",
    timestamp_paths=("unixTime",),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
