"""Tailscale configuration audit logs (`tailscale:audit`).

Documentation:
https://tailscale.com/docs/features/logging/audit-logging
https://tailscale.com/api (Logging: "List configuration audit logs")
https://tailscale.com/docs/features/oauth-clients
"""

from __future__ import annotations

from typing import Any, Dict, Tuple

from . import SourceType, register
from ._common import FAILURE, SUCCESS, as_dict, ecs, email, first, safe, text

_FAILED_TARGET = "FAILED_REQUEST"


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one configuration audit log entry to the `ecs` object."""
    actor = as_dict(event.get("actor"))
    target = as_dict(event.get("target"))
    kind = text(target.get("type"))
    # Tailscale names an event `<target type>.<action>[.<property>]`, as in its API filter.
    parts = [part for part in (kind, text(event.get("action")), text(target.get("property")))
             if part]
    error = text(event.get("error"))
    failed = error is not None or kind == _FAILED_TARGET
    login = text(actor.get("loginName"))
    name = first(target.get("name"), target.get("id"))
    return ecs({
        "event.action": ".".join(parts) or None,
        "event.outcome": (FAILURE if failed else SUCCESS) if parts else None,
        "event.provider": "tailscale",
        "user.name": first(login, actor.get("displayName")),
        "user.id": text(actor.get("id")),
        "user.email": email(login),
        "user.target.name": name if kind == "USER" else None,
        "resource.name": name,
        "resource.type": kind if name else None,
        "error.message": error,
    })


SETUP = """\
1. In the Tailscale admin console open the **Trust credentials** page, select
   **Credential**, then **OAuth**. Among the operations select only **Read** for the
   configuration logs, which is the scope `logs:configuration:read`, and generate the
   credential. Copy the client ID and the client secret; the secret is shown once.
   This takes an Owner, Admin, Network admin or IT admin. An OAuth client is not tied
   to a person, does not expire and, scoped like this, can read nothing but these logs.
2. In Trailgrep add a pull source of type `tailscale:audit` with the client ID and the
   client secret. Leave the tailnet as `-` to use the tailnet the client belongs to.
3. Alternative: an API access token from the **Keys** page. It carries every
   permission of the user who created it and expires after at most 90 days, so
   prefer the OAuth client.
4. Configuration audit logs are on for every tailnet and plan and are kept for 90
   days. Trailgrep polls every few minutes, re-reads the last five minutes each time and
   keeps its place between polls. The first poll reads the last 24 hours.
"""

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "action": "UPDATE",
        "actor": {"displayName": "Alice Architect", "id": "uZKk3KSfrH11DEVEL",
                  "loginName": "alice@example.com", "type": "USER"},
        "deferredAt": "0001-01-01T00:00:00Z",
        "eventGroupID": "0378d8f57300d172ef7ae3826e097ef0",
        "eventTime": "2026-12-20T10:13:30.136022207Z",
        "new": "2027-06-18T10:13:30.134350003Z",
        "old": "0001-01-01T00:00:00Z",
        "origin": "ADMIN_CONSOLE",
        "target": {"id": "nBLYviWLGB21DEVEL", "name": "build-server.example.ts.net",
                   "property": "KEY_EXPIRY_TIME", "type": "NODE"},
        "type": "CONFIG",
    },
    {
        "action": "CREATE",
        "actor": {"displayName": "Bob Builder", "id": "uc4p8fRHvJ11DEVEL",
                  "loginName": "bob@example.com", "type": "USER"},
        "deferredAt": "0001-01-01T00:00:00Z",
        "eventGroupID": "5f1d7e2a9c3b4d6e8f0a1b2c3d4e5f60",
        "eventTime": "2026-12-20T10:40:58.838529518Z",
        "new": {"capabilities": ["CONTROL_API_SCOPE_ALL_READ", "CONTROL_API_SCOPE_ALL"],
                "expires": "2027-03-20 10:40:58.653877012 +0000 UTC"},
        "origin": "ADMIN_CONSOLE",
        "target": {"id": "kQ7mT2vX9c11DEVEL", "name": "Control API key", "type": "API_KEY"},
        "type": "CONFIG",
    },
    {
        "action": "UPDATE",
        "actor": {"displayName": "Carol Contractor", "id": "uR5nW8yB3d11DEVEL",
                  "loginName": "carol@example.com", "type": "USER"},
        "deferredAt": "0001-01-01T00:00:00Z",
        "eventGroupID": "9a8b7c6d5e4f30211203f4e5d6c7b8a9",
        "eventTime": "2026-12-20T11:02:11.004215331Z",
        "origin": "CONFIG_API",
        "target": {"id": "T9xL4pQ2Zs11DEVEL", "name": "example.com", "property": "ACL",
                   "type": "TAILNET"},
        "error": "user does not have permission to edit the tailnet policy file",
        "type": "CONFIG",
    },
)

SOURCE = register(SourceType(
    id="tailscale:audit",
    title="Tailscale configuration audit logs",
    category="network",
    connection=("pull",),
    default_format="jsonl",
    timestamp_paths=("eventTime",),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
