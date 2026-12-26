"""Teleport audit events (`teleport:audit`).

Teleport's Auth Service records every login, session, command and administrative change
as a JSON object with an `event` type, a `code`, a `time` and a `uid`.
Reference: https://goteleport.com/docs/reference/deployment/monitoring/audit/
"""

from __future__ import annotations

from typing import Any, Dict, Tuple

from . import SourceType, register
from ._common import FAILURE, SUCCESS, ecs, email, first, host_port, safe, text

# Event fields that name what was accessed, with the kind of thing it is.
_RESOURCES = (
    ("server_hostname", "node"), ("db_service", "database"), ("kubernetes_cluster", "kube"),
    ("app_name", "app"), ("desktop_name", "windows_desktop"), ("server_id", "node"),
    ("name", "resource"),
)


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one audit event to the `ecs` object."""
    kind = text(event.get("event"))
    if kind is None:
        return {}
    code = text(event.get("code"))
    success = event.get("success")
    if isinstance(success, bool):
        outcome = SUCCESS if success else FAILURE
    elif code and code[-1:] in ("W", "E"):
        outcome = FAILURE  # event codes end in I for info, W for warning, E for error
    else:
        outcome = SUCCESS
    client, client_port = host_port(event.get("addr.remote"))
    server, server_port = host_port(event.get("addr.local"))
    user = text(event.get("user"))
    for key, resource_type in _RESOURCES:
        resource = text(event.get(key))
        if resource:
            break
    else:
        resource_type = None
    return ecs({
        "event.action": kind,
        "event.outcome": outcome,
        "event.provider": "teleport",
        "user.name": user,
        "user.email": email(user),
        # `login` is the operating system account the session runs as.
        "user.target.name": first(event.get("login"), event.get("db_user")),
        "source.ip": client,
        "source.port": client_port,
        "destination.ip": server,
        "destination.port": server_port,
        "user_agent.original": text(event.get("user_agent")),
        "resource.name": resource,
        "resource.type": resource_type,
        "error.code": code if outcome == FAILURE else None,
        "error.message": first(event.get("error"), event.get("message"))
                         if outcome == FAILURE else None,
    })


SETUP = """\
1. Self-hosted clusters that use the default file audit log: ship
   `/var/lib/teleport/log/events.log` from the Auth Service host to S3 with the log
   forwarder you already run. It holds one JSON event per line.
2. Teleport Cloud, or clusters that store events in DynamoDB or Firestore: run the
   Teleport Event Handler plugin. It reads events through the Teleport API and
   forwards them to Fluentd, whose `s3` output writes them to your bucket, one JSON
   object per line.
3. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on the bucket.
4. In Trailgrep add an S3 source of type `teleport:audit` with the bucket and the prefix.
5. Session recordings are a separate, binary format and are not ingested.
"""

# The first sample is the `session.start` event of the Teleport page above (comments
# removed, addresses and user name replaced). The others use the documented fields of
# `user.login` and `exec` events.
SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "event": "session.start",
        "uid": "59cf8d1b-7b36-4894-8e90-9d9713b6b9ef",
        "user": "alice@example.com",
        "login": "root",
        "namespace": "default",
        "server_id": "f84f7386-5e22-45ff-8f7d-b8079742e63f",
        "server_labels": {"datacenter": "us-east-1", "label-b": "x"},
        "sid": "8d3895b6-e9dd-11e6-94de-40167e68e931",
        "addr.local": "10.5.1.15:3022",
        "addr.remote": "198.51.100.24:42146",
        "size": "80:25",
        "time": "2017-02-03T06:54:05Z",
    },
    {
        "event": "user.login",
        "code": "T1000W",
        "uid": "6a7b8c9d-0e1f-4a2b-8c3d-4e5f6a7b8c9d",
        "time": "2026-12-20T11:45:10.218Z",
        "cluster_name": "teleport.example.com",
        "user": "mallory@example.com",
        "method": "local",
        "success": False,
        "error": "invalid username, password or second factor",
        "addr.remote": "203.0.113.80:44321",
        "user_agent": "Mozilla/5.0 (X11; Linux x86_64)",
    },
    {
        "event": "exec",
        "code": "T3002E",
        "ei": 4,
        "uid": "7b8c9d0e-1f2a-4b3c-9d4e-5f6a7b8c9d0e",
        "time": "2026-12-20T11:46:02.004Z",
        "cluster_name": "teleport.example.com",
        "user": "alice@example.com",
        "login": "deploy",
        "namespace": "default",
        "server_id": "f84f7386-5e22-45ff-8f7d-b8079742e63f",
        "server_hostname": "db-01",
        "sid": "9c0d1e2f-3a4b-4c5d-8e6f-7a8b9c0d1e2f",
        "addr.local": "10.5.1.15:3022",
        "addr.remote": "198.51.100.24:42190",
        "command": "cat /etc/shadow",
        "exitCode": 1,
        "exitError": "exit status 1",
    },
)

SOURCE = register(SourceType(
    id="teleport:audit",
    title="Teleport audit events",
    category="identity",
    connection=("s3", "push"),
    default_format="jsonl",
    timestamp_paths=("time",),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
