"""Jamf Platform audit events (`jamf:audit`).

Documentation: https://developer.jamf.com/platform-api/reference/filterauditevents
"""

from __future__ import annotations

from typing import Any, Dict, Tuple

from . import SourceType, register
from ._common import UNKNOWN, as_dict, ecs, email, first, ip, safe, text


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one audit event to the `ecs` object.

    Gateway events (`auditSource` is `api-gateway`) say who called which path; service
    events say what changed and carry no actor.
    """
    actor = as_dict(event.get("actor"))
    request = as_dict(event.get("requestContext"))
    action = text(event.get("auditType"))
    resource = text(event.get("resourceId"))
    return ecs({
        "event.action": action,
        # Jamf records that a request or change happened, not how it ended.
        "event.outcome": UNKNOWN,
        "event.provider": first(event.get("auditSource"), "jamf"),
        "user.name": first(actor.get("displayName"), actor.get("id"), request.get("oauthClientId")),
        "user.id": text(actor.get("id")),
        "user.email": email(actor.get("displayName")),
        "source.ip": ip(request.get("remoteIp")),
        "user_agent.original": text(request.get("userAgent")),
        "http.request.method": text(request.get("method")),
        "url.path": text(request.get("path")),
        "resource.name": resource,
        "resource.type": action.split(".")[0] if action and resource and "." in action else None,
    })


SETUP = """\
1. Sign in to Jamf Account as an administrator and open **Integrations**. Create an
   integration scoped to the **platform environment** that holds your Jamf tenants.
2. Grant the integration exactly one permission: `audit:read`. It allows reading audit
   events and nothing else.
3. Copy the client ID and the client secret. The secret is shown once. Integrations
   expire after six months, so plan to replace the secret before then.
4. Copy the platform environment ID (a UUID) from the integration details panel, and
   note the region of the environment: `us`, `eu` or `apac`.
5. In Trailgrep add a pull source of type `jamf:audit` with the region, the environment
   ID, the client ID and the client secret.
6. Trailgrep asks for the audit sources `api-gateway`, `blueprints` and `ai-policy`. If your
   environment emits others, add them to the list of audit sources; the Jamf endpoint
   `GET /audit/v1/audit/sources` names them.
7. Trailgrep polls every few minutes and keeps its place between polls. The first poll
   reads the last 24 hours.
"""

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "auditId": "7d3f9b2a-5c1e-4a8b-9f2d-000000000001",
        "txId": "4b2c1d0e-8f7a-4e6b-bc5d-0000000000a1",
        "auditSource": "api-gateway",
        "auditType": "api.call",
        "orgId": "org-1a2b3c",
        "tenantId": None,
        "environmentId": "e77c1408-10c8-4007-b177-000000000001",
        "resourceId": None,
        "time": "2026-12-20T09:30:11.204Z",
        "actor": {"id": "auth0|5f3a2b1c9d8e7f6a5b4c3d2e", "kind": "user",
                  "displayName": "erin@example.com"},
        "requestContext": {
            "method": "POST",
            "path": "/api/v1/blueprints",
            "route": "/api/v1/blueprints",
            "remoteIp": "198.51.100.42",
            "userAgent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
        },
    },
    {
        "auditId": "7d3f9b2a-5c1e-4a8b-9f2d-000000000002",
        "txId": "4b2c1d0e-8f7a-4e6b-bc5d-0000000000a1",
        "auditSource": "blueprints",
        "auditType": "blueprint.created",
        "orgId": "org-1a2b3c",
        "tenantId": "tenant-9f8e7d",
        "environmentId": "e77c1408-10c8-4007-b177-000000000001",
        "resourceId": "bp-001",
        "time": "2026-12-20T09:30:11.530Z",
        "data": {"blueprintId": "bp-001", "action": "created", "name": "Laptop baseline"},
    },
    {
        "auditId": "7d3f9b2a-5c1e-4a8b-9f2d-000000000003",
        "txId": "4b2c1d0e-8f7a-4e6b-bc5d-0000000000a2",
        "auditSource": "api-gateway",
        "auditType": "api.call",
        "orgId": "org-1a2b3c",
        "tenantId": None,
        "environmentId": "e77c1408-10c8-4007-b177-000000000001",
        "resourceId": None,
        "time": "2026-12-20T10:02:47.018Z",
        "actor": {"id": "49d3ef33-24a9-4936-bda1-000000000003", "kind": "client"},
        "requestContext": {
            "method": "DELETE",
            "path": "/devices/v1/devices/0f6d5c4b-1111-4222-8333-000000000003",
            "route": "/devices/v1/devices/{id}",
            "remoteIp": "203.0.113.19",
            "userAgent": "example-automation/1.4",
            "oauthClientId": "49d3ef33-24a9-4936-bda1-000000000003",
        },
    },
)

SOURCE = register(SourceType(
    id="jamf:audit",
    title="Jamf audit events",
    category="endpoint",
    connection=("pull",),
    default_format="jsonl",
    timestamp_paths=("time",),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
