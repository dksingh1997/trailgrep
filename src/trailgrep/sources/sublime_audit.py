"""Sublime Security audit log events (`sublime:audit`).

Documentation:
https://docs.sublime.security/reference/listeventsinauditlog
https://docs.sublime.security/docs/export-audit-logs-and-message-events
https://docs.sublime.security/docs/role-based-access-control-rbac
"""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from . import SourceType, register
from ._common import UNKNOWN, as_dict, dig, ecs, email, first, ip, safe, text


def address(value: Any) -> Optional[str]:
    """An IP address from Sublime's `198.51.100.24/32` form."""
    found = text(value)
    return ip(found.split("/", 1)[0]) if found else None


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one audit log event to the `ecs` object."""
    user = as_dict(event.get("created_by"))
    request = as_dict(dig(event, "data", "request"))
    group = text(dig(event, "data", "message_group", "id"))
    message = text(dig(event, "data", "message", "id"))
    full_name = " ".join(part for part in (text(user.get("first_name")),
                                           text(user.get("last_name"))) if part)
    return ecs({
        "event.action": text(event.get("type")),
        # The audit log records the request, not whether it was allowed.
        "event.outcome": UNKNOWN,
        "event.provider": "sublime",
        "user.name": first(user.get("email_address"), full_name, request.get("api_key_name"),
                           user.get("id")),
        "user.id": text(user.get("id")),
        "user.email": email(user.get("email_address")),
        "source.ip": address(request.get("ip")),
        "user_agent.original": text(request.get("user_agent")),
        "http.request.method": text(request.get("method")),
        "url.path": text(request.get("path")),
        "resource.name": group or message,
        "resource.type": "message_group" if group else ("message" if message else None),
    })


SETUP = """\
1. Sign in to Sublime as an Admin and open **Admin > Account**. Create a custom role
   that holds exactly two permissions: `read_audit_log` (to read the log) and
   `create_api_keys` (so the user can make its own key). Of the built-in roles only
   Admin can read the audit log, and Admin can change everything, so prefer the
   custom role.
2. Create a dedicated user for Trailgrep with that role and sign in as that user.
3. Open **Automate > API**, choose **New Key**, name it, and copy the key. Sublime
   shows it once. The key acts with the role of the user who created it.
4. In Trailgrep add a pull source of type `sublime:audit` with the API key. Keep the
   default URL `https://platform.sublime.security` for Sublime Cloud, or enter the
   base URL of your own deployment.
5. Trailgrep polls the audit log every few minutes and keeps its place between polls. The
   first poll reads the last 24 hours.
"""

_CHROME = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
           "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
_ADMIN = {
    "id": "8ccab895-d27f-4250-9d51-000000000001",
    "first_name": "Erin",
    "last_name": "Admin",
    "email_address": "admin@example.com",
    "phone_number": None,
    "created_at": "2025-06-21T18:09:27.66874Z",
    "updated_at": "2026-06-14T09:11:38.629119Z",
    "role": "admin",
    "is_enrolled": True,
    "google_oauth_user_id": "",
    "microsoft_oauth_user_id": "",
}
_GROUP = "0c8e2ef2a2eb02fbbdafb74c8dc5e27ab1096527cc1d07483cf4519a5478dd5f"

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "id": "beace168-2c8f-43ca-9e4b-000000000001",
        "type": "message.view_contents",
        "created_at": "2026-12-20T09:59:29.58391Z",
        "data": {
            "request": {
                "id": "c61dafcb-dfdd-41bb-acdc-000000000001",
                "path": "/v1/messages/groups/" + _GROUP,
                "method": "GET",
                "query": {},
                "body": "",
                "authentication_method": "user_session",
                "ip": "198.51.100.77/32",
                "user_agent": _CHROME,
            }
        },
        "created_by": _ADMIN,
    },
    {
        "id": "a7e29e07-6ce6-429a-88a7-000000000002",
        "type": "message_group.trash",
        "created_at": "2026-12-20T10:01:25.252995Z",
        "data": {
            "message_group": {"id": _GROUP},
            "request": {
                "id": "316a16b1-2658-4b9b-bc74-000000000002",
                "path": "/v1/messages/groups/%s/delete" % _GROUP,
                "method": "POST",
                "query": {},
                "body": "{\"review_comment\":\"\",\"share_with_sublime\":false}",
                "authentication_method": "user_session",
                "ip": "198.51.100.77/32",
                "user_agent": _CHROME,
            },
        },
        "created_by": _ADMIN,
    },
    {
        "id": "6930efb2-bc40-4e90-a206-000000000003",
        "type": "rule.update",
        "created_at": "2026-12-20T11:12:03.004811Z",
        "data": {
            "request": {
                "id": "9d2f6a10-77aa-4c1e-8f00-000000000003",
                "path": "/v1/rules/5b1f0c2d-0000-4a5b-8c6d-000000000003",
                "method": "PATCH",
                "query": {},
                "body": "{\"active\":false}",
                "authentication_method": "api_key",
                "api_key_name": "terraform",
                "ip": "203.0.113.19/32",
                "user_agent": "example-automation/1.4",
            }
        },
        "created_by": {
            "id": "1f6d5c4b-1111-4222-8333-000000000003",
            "first_name": "",
            "last_name": "",
            "email_address": "",
            "role": "engineer",
            "is_enrolled": True,
            "service_account": "automation",
        },
    },
)

SOURCE = register(SourceType(
    id="sublime:audit",
    title="Sublime Security audit log",
    category="saas",
    connection=("pull",),
    default_format="jsonl",
    timestamp_paths=("created_at",),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
