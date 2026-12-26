"""GitLab audit events (`gitlab:audit`).

Documentation:
https://docs.gitlab.com/api/audit_events/
https://docs.gitlab.com/user/compliance/audit_event_types/
https://docs.gitlab.com/user/group/settings/group_access_tokens/
"""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from . import SourceType, register
from ._common import FAILURE, SUCCESS, as_dict, ecs, email, first, ip, safe, text

# An audit event records something that happened, so it is a success unless its type
# says otherwise (`omniauth_login_failed`, `deployment_rejected`).
_FAILURE_WORDS = ("failed", "rejected", "denied")
# Older events have no type; they say what was done in one of these detail keys.
_VERBS = ("add", "remove", "change")
_TYPES = {"Gitlab::Audit::InstanceScope": "Instance"}


def _action(event: Dict[str, Any], details: Dict[str, Any]) -> Optional[str]:
    name = text(event.get("event_name"))
    if name:
        return name
    for verb in _VERBS:
        what = text(details.get(verb))
        if what:
            return "%s %s" % (verb, what)
    return text(details.get("custom_message"))


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one audit event to the `ecs` object."""
    details = as_dict(event.get("details"))
    action = _action(event, details)
    failed = action is not None and any(word in action.lower() for word in _FAILURE_WORDS)
    kind = first(details.get("target_type"), event.get("entity_type"))
    target = first(details.get("target_details"), details.get("entity_path"))
    return ecs({
        "event.action": action,
        "event.outcome": (FAILURE if failed else SUCCESS) if action else None,
        "event.provider": "gitlab",
        "user.name": text(details.get("author_name")),
        "user.id": text(event.get("author_id")),
        "user.email": email(details.get("author_email")),
        "user.target.name": target if kind == "User" else None,
        "source.ip": ip(details.get("ip_address")),
        "resource.name": target,
        "resource.type": _TYPES.get(kind, kind) if target and kind else None,
        "error.message": text(details.get("custom_message")) if failed else None,
    })


SETUP = """\
Audit events need GitLab Premium or Ultimate. Choose the scope that fits.

**Groups** (GitLab.com, GitLab Self-Managed, GitLab Dedicated).

1. In the top-level group open **Settings > Access tokens** and add a group access
   token with the role **Owner** and only the scope `read_api`. Set an expiry date and
   copy the token. The Owner role is what GitLab requires to see the audit events of
   all users; a lower role sees only its own actions. `read_api` is read-only.
2. In Trailgrep add a pull source of type `gitlab:audit` with the token and the group's
   full path or numeric ID in **Groups**. Several groups can be listed when one token
   can read each of them, for example a personal access token (scope `read_api`) of a
   user who is Owner of every listed group. GitLab has a separate endpoint for project
   audit events, which this source does not read.

**Instance** (GitLab Self-Managed and GitLab Dedicated only).

1. Sign in as an administrator, ideally a dedicated account, open **User settings >
   Access tokens** and add a personal access token with only the scope `read_api` and
   an expiry date. GitLab serves instance audit events to administrators only.
2. In Trailgrep add a pull source of type `gitlab:audit` with the token, the address of
   the instance as **GitLab URL**, and **Groups** left empty.

In both cases Trailgrep polls every few minutes and keeps its place between polls. The
first poll reads the last 24 hours. If GitLab answers 403 `insufficient_scope`, its
message lists the scopes it accepts. The source stops when the token expires.
"""

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "id": 1041,
        "author_id": 17,
        "entity_id": 6,
        "entity_type": "Project",
        "event_name": "project_archived",
        "details": {
            "custom_message": "Project archived",
            "author_name": "Alice Example",
            "author_email": "alice@example.com",
            "target_id": "example-org/billing",
            "target_type": "Project",
            "target_details": "example-org/billing",
            "ip_address": "198.51.100.42",
            "entity_path": "example-org/billing",
        },
        "created_at": "2026-12-20T07:00:41.885Z",
    },
    {
        "id": 1042,
        "author_id": 17,
        "entity_id": 60,
        "entity_type": "Group",
        "event_name": "group_access_token_creation_failed",
        "details": {
            "custom_message": "Attempted to create group access token but failed with "
                              "message: User does not have permission to create group "
                              "access token",
            "author_name": "Bob Example",
            "author_email": "bob@example.com",
            "target_id": 60,
            "target_type": "Group",
            "target_details": "example-org",
            "ip_address": "203.0.113.9",
            "entity_path": "example-org",
        },
        "created_at": "2026-12-20T08:36:44.162Z",
    },
    {
        "id": 1043,
        "author_id": 51,
        "entity_id": 51,
        "entity_type": "User",
        "event_name": None,
        "details": {
            "change": "email address",
            "from": "carol@example.org",
            "to": "carol@example.com",
            "author_name": "Carol Example",
            "author_email": "carol@example.com",
            "target_id": 51,
            "target_type": "User",
            "target_details": "Carol Example",
            "ip_address": None,
            "entity_path": "carol",
        },
        "created_at": "2026-12-20T09:34:25.639Z",
    },
)

SOURCE = register(SourceType(
    id="gitlab:audit",
    title="GitLab audit events",
    category="code",
    connection=("pull",),
    default_format="jsonl",
    timestamp_paths=("created_at",),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
