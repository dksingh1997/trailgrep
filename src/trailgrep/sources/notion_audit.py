"""Notion audit log events (`notion:audit`).

Documentation:
https://www.notion.com/help/audit-log
https://www.notion.com/help/security-and-privacy (Enterprise plan: audit log and SIEM)

Notion sends audit events itself: a workspace owner on the Enterprise plan connects a
SIEM in the workspace settings and Notion posts each event to an HTTP endpoint. There is
no public API to poll, so this source connects by push.

BETA: the record shape is the one Notion's SIEM integration delivers, an object under
`event` with `id`, `timestamp`, `workspace_id`, `type`, `actor`, `ip_address`,
`platform` and `details`. It has not been checked against a live workspace; the
normaliser reads the same fields with or without the `event` wrapper and copes with
missing parts.
"""

from __future__ import annotations

from typing import Any, Dict, Tuple

from . import SourceType, register
from ._common import FAILURE, SUCCESS, as_dict, ecs, email, first, ip, safe, text

_TARGET_KEYS = ("page_id", "database_id", "teamspace_id", "workspace_id", "user_id",
                "integration_id", "name", "id")


def _target(details: Dict[str, Any]) -> Any:
    target = as_dict(details.get("target"))
    kind = text(target.get("type"))
    name = first(target.get(kind) if kind else None,
                 *[target.get(key) for key in _TARGET_KEYS])
    if name is None:
        name = first(details.get("page_name"), details.get("name"))
    if kind and kind.endswith("_id"):
        kind = kind[:-3]
    return name, kind


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one audit event to the `ecs` object."""
    inner = as_dict(event.get("event")) or event
    action = text(inner.get("type"))
    actor = as_dict(inner.get("actor"))
    person = as_dict(actor.get("person"))
    bot = as_dict(actor.get("bot"))
    details = as_dict(inner.get("details"))
    resource, kind = _target(details)
    address = text(person.get("email"))
    failed = action is not None and ("fail" in action or "denied" in action)
    return ecs({
        "event.action": action,
        "event.outcome": (FAILURE if failed else SUCCESS) if action else None,
        "event.provider": "notion",
        "user.name": first(address, actor.get("name"), bot.get("name"), actor.get("id")),
        "user.id": text(actor.get("id")),
        "user.email": email(address),
        "source.ip": ip(inner.get("ip_address")),
        "resource.name": resource,
        "resource.type": kind if resource else None,
    })


SETUP = """\
1. Audit events are available on the Notion Enterprise plan. Sign in as a workspace
   owner.
2. Create a push receiver of type `notion:audit` in Trailgrep and copy its HEC URL and
   its token.
3. In Notion open **Settings > Security & data** (in older workspaces **Settings &
   members > Security & identity**), find **Audit log** and choose to connect a SIEM.
   Pick **Splunk**, paste the receiver's HEC URL as the HTTP Event Collector URL and
   the token as the HEC token. Trailgrep accepts the HTTP Event Collector format.
4. Save. Notion sends events from now on; it does not send the events that happened
   before the connection was made.
5. Open a page in the workspace to cause an event, then search for
   `_type="notion:audit"` to confirm that it arrived.
"""

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "event": {
            "id": "7c1f0e2d-3b4a-4c5d-8e6f-7a8b9c0d1e2f",
            "timestamp": "2026-12-20T11:58:02.000Z",
            "workspace_id": "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
            "actor": {"id": "1d2e3f4a-5b6c-4d7e-8f9a-0b1c2d3e4f5a", "object": "user",
                      "type": "person", "person": {"email": "alice@example.com"}},
            "ip_address": "198.51.100.23",
            "platform": "web",
            "type": "page.permissions.shared_to_web",
            "details": {"target": {"type": "page_id",
                                   "page_id": "9f8e7d6c-5b4a-4c3d-8e2f-1a0b9c8d7e6f"},
                        "page_name": "Q4 payroll plan"},
        },
    },
    {
        "event": {
            "id": "2b3c4d5e-6f7a-4b8c-9d0e-1f2a3b4c5d6e",
            "timestamp": "2026-12-20T11:31:40.000Z",
            "workspace_id": "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
            "actor": {"id": "4a5b6c7d-8e9f-4a0b-8c1d-2e3f4a5b6c7d", "object": "user",
                      "type": "person", "person": {"email": "bob@example.com"}},
            "ip_address": "203.0.113.77",
            "platform": "desktop",
            "type": "workspace.content_exported",
            "details": {"target": {"type": "workspace_id",
                                   "workspace_id": "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"},
                        "export_format": "markdown"},
        },
    },
    {
        "event": {
            "id": "5e6f7a8b-9c0d-4e1f-8a2b-3c4d5e6f7a8b",
            "timestamp": "2026-12-20T10:05:13.000Z",
            "workspace_id": "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
            "actor": {"id": "6c7d8e9f-0a1b-4c2d-8e3f-4a5b6c7d8e9f", "object": "user",
                      "type": "person", "person": {"email": "carol@example.com"}},
            "ip_address": "198.51.100.140",
            "platform": "web",
            "type": "user.login_failed",
            "details": {"authType": "saml"},
        },
    },
)

SOURCE = register(SourceType(
    id="notion:audit",
    title="Notion audit log",
    category="saas",
    connection=("push",),
    default_format="jsonl",
    timestamp_paths=("event.timestamp", "timestamp"),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
