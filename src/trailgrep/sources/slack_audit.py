"""Slack Audit Logs API entries, Enterprise Grid only (`slack:audit`)."""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from . import SourceType, register
from ._common import FAILURE, SUCCESS, as_dict, dig, ecs, email, first, ip, safe, text

_FAILURE_WORDS = ("failed", "denied", "rejected")


def _outcome(action: Optional[str]) -> Optional[str]:
    """Entries record completed actions; a few action names say that something failed."""
    if action is None:
        return None
    return FAILURE if any(word in action.lower() for word in _FAILURE_WORDS) else SUCCESS


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one audit log entry to the `ecs` object."""
    action = text(event.get("action"))
    actor = as_dict(dig(event, "actor", "user"))
    context = as_dict(event.get("context"))
    entity = as_dict(event.get("entity"))
    # `entity` is `{"type": "channel", "channel": {...}}`: the detail sits under the type name.
    kind = text(entity.get("type"))
    detail = as_dict(entity.get(kind)) if kind else {}
    entity_name = first(detail.get("name"), detail.get("email"), detail.get("title"),
                        detail.get("id"))
    return ecs({
        "event.action": action,
        "event.outcome": _outcome(action),
        "event.provider": "slack",
        "user.name": first(actor.get("name"), actor.get("email"), actor.get("id")),
        "user.id": text(actor.get("id")),
        "user.email": email(actor.get("email")),
        "user.target.name": first(detail.get("email"), entity_name) if kind == "user" else None,
        "source.ip": ip(context.get("ip_address")),
        "user_agent.original": text(context.get("ua")),
        "resource.name": entity_name,
        "resource.type": kind,
    })


SETUP = """\
1. The Audit Logs API is available on Slack Enterprise Grid only.
2. Create a Slack app at api.slack.com, add the user token scope `auditlogs:read`, and
   make the app available for organization-wide installation.
3. Have the organization owner install the app on the **organization**, not on a single
   workspace. Slack issues a user token that starts with `xoxp-`.
4. In Trailgrep add a pull source of type `slack:audit` and enter that token.
5. Slack keeps the audit log for a limited time. Trailgrep reads the last 24 hours on the
   first poll and then keeps up from there.
"""

_UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
       "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "id": "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "date_create": 1797763200,
        "action": "user_login",
        "actor": {
            "type": "user",
            "user": {"id": "W0EXAMPLE01", "name": "Alice Example", "email": "alice@example.com",
                     "team": "T0EXAMPLE01"},
        },
        "entity": {
            "type": "user",
            "user": {"id": "W0EXAMPLE01", "name": "Alice Example", "email": "alice@example.com",
                     "team": "T0EXAMPLE01"},
        },
        "context": {
            "location": {"type": "enterprise", "id": "E0EXAMPLE01", "name": "Example Corp",
                         "domain": "example-corp"},
            "ua": _UA,
            "ip_address": "198.51.100.24",
            "session_id": 100000000042,
        },
    },
    {
        "id": "1b2c3d4e-5f60-4b7c-9d8e-0f1a2b3c4d5e",
        "date_create": 1797763270,
        "action": "user_login_failed",
        "actor": {
            "type": "user",
            "user": {"id": "W0EXAMPLE02", "name": "Bob Example", "email": "bob@example.com",
                     "team": "T0EXAMPLE01"},
        },
        "entity": {
            "type": "user",
            "user": {"id": "W0EXAMPLE02", "name": "Bob Example", "email": "bob@example.com",
                     "team": "T0EXAMPLE01"},
        },
        "context": {
            "location": {"type": "enterprise", "id": "E0EXAMPLE01", "name": "Example Corp",
                         "domain": "example-corp"},
            "ua": "python-requests/2.31.0",
            "ip_address": "203.0.113.80",
        },
    },
    {
        "id": "2c3d4e5f-6071-4c8d-8e9f-0a1b2c3d4e5f",
        "date_create": 1797763800,
        "action": "public_channel_converted_to_private",
        "actor": {
            "type": "user",
            "user": {"id": "W0EXAMPLE09", "name": "Erin Admin", "email": "admin@example.com",
                     "team": "T0EXAMPLE01"},
        },
        "entity": {
            "type": "channel",
            "channel": {"id": "C0EXAMPLE77", "name": "incident-2026-12", "privacy": "private",
                        "is_shared": False, "is_org_shared": False},
        },
        "context": {
            "location": {"type": "workspace", "id": "T0EXAMPLE01", "name": "Example Engineering",
                         "domain": "example-eng"},
            "ua": _UA,
            "ip_address": "2001:db8:1f0a::4c2",
        },
        "details": {"previous_privacy": "public"},
    },
)

SOURCE = register(SourceType(
    id="slack:audit",
    title="Slack audit logs",
    category="saas",
    connection=("pull",),
    default_format="jsonl",
    timestamp_paths=("date_create",),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
