"""Atlassian organization audit events from the Admin API (`atlassian:audit`)."""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from . import SourceType, register
from ._common import (FAILURE, SUCCESS, as_dict, as_list, country_code, dig, ecs, email, first,
                      ip, safe, text)

_USER_TYPES = ("user", "users")


def _outcome(action: Optional[str]) -> Optional[str]:
    """Events record completed actions; a few action names say that something failed."""
    if action is None:
        return None
    return FAILURE if "fail" in action.lower() else SUCCESS


def _label(item: Dict[str, Any]) -> Optional[str]:
    """The most readable name of a `context` or `container` entry."""
    attributes = as_dict(item.get("attributes"))
    return first(attributes.get("email"), attributes.get("name"), attributes.get("siteName"),
                 attributes.get("siteHostName"), item.get("id"))


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one organization event to the `ecs` object."""
    attributes = as_dict(event.get("attributes"))
    actor = as_dict(attributes.get("actor"))
    action = text(attributes.get("action"))

    # `context` lists the objects the action touched; `container` says where it happened.
    target_user = resource_name = resource_type = None
    for item in as_list(attributes.get("context")) + as_list(attributes.get("container")):
        item = as_dict(item)
        kind = text(item.get("type"))
        label = _label(item)
        if label is None:
            continue
        if kind in _USER_TYPES:
            target_user = target_user or label
        elif resource_name is None:
            resource_name, resource_type = label, kind

    return ecs({
        "event.action": action,
        "event.outcome": _outcome(action),
        "event.provider": "atlassian",
        "user.name": first(actor.get("email"), actor.get("name"), actor.get("id")),
        "user.id": text(actor.get("id")),
        "user.email": email(actor.get("email")),
        "user.target.name": target_user,
        "source.ip": ip(dig(attributes, "location", "ip")),
        "source.geo.country_iso_code": country_code(
            dig(attributes, "location", "countryName")),
        "resource.name": resource_name,
        "resource.type": resource_type,
    })


SETUP = """\
1. Organization audit events need Atlassian Guard (formerly Atlassian Access) on the
   organization.
2. Sign in to admin.atlassian.com as an organization admin, open **Settings > API keys**
   and create an API key. Set an expiry date that matches your rotation policy.
3. Copy the key and the organization ID shown beside it.
4. In Trailgrep add a pull source of type `atlassian:audit` and enter the organization ID
   and the API key.
5. The log covers organization-level activity: user and group changes, product access,
   authentication policies and API tokens. Product-level audit logs (Jira, Confluence)
   are separate and are not read by this source.
"""

_ORG = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
_EVENTS_URL = "https://api.atlassian.com/admin/v1/orgs/" + _ORG + "/events/%s"

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "id": "7d8e9f0a-1b2c-4d3e-9f4a-5b6c7d8e9f01",
        "type": "events",
        "attributes": {
            "time": "2026-12-20T10:30:00.512Z",
            "action": "user_added_to_group",
            "actor": {
                "id": "557058:0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
                "name": "Erin Admin",
                "email": "admin@example.com",
                "links": {"self": "https://api.atlassian.com/users/"
                                  "557058:0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d/manage/profile"},
            },
            "context": [
                {
                    "id": "557058:1b2c3d4e-5f60-4b7c-9d8e-0f1a2b3c4d5e",
                    "type": "users",
                    "attributes": {"name": "Bob Example", "email": "bob@example.com"},
                },
                {
                    "id": "2c3d4e5f-6071-4c8d-8e9f-0a1b2c3d4e5f",
                    "type": "groups",
                    "attributes": {"name": "site-admins"},
                },
            ],
            "container": [
                {
                    "id": "3d4e5f60-7182-4d9e-9fa0-1b2c3d4e5f60",
                    "type": "sites",
                    "attributes": {"siteName": "example",
                                   "siteHostName": "https://example.atlassian.net"},
                }
            ],
            "location": {"ip": "198.51.100.77", "geo": "53.3331,-6.2489",
                         "countryName": "Ireland", "regionName": "Leinster", "city": "Dublin"},
        },
        "links": {"self": _EVENTS_URL % "7d8e9f0a-1b2c-4d3e-9f4a-5b6c7d8e9f01"},
    },
    {
        "id": "8e9f0a1b-2c3d-4e4f-8a5b-6c7d8e9f0a12",
        "type": "events",
        "attributes": {
            "time": "2026-12-20T10:36:19.044Z",
            "action": "user_login_failed",
            "actor": {
                "id": "557058:1b2c3d4e-5f60-4b7c-9d8e-0f1a2b3c4d5e",
                "name": "Bob Example",
                "email": "bob@example.com",
            },
            "context": [],
            "container": [
                {"id": _ORG, "type": "organizations", "attributes": {"name": "Example Corp"}}
            ],
            "location": {"ip": "203.0.113.80", "countryName": "Netherlands",
                         "regionName": "North Holland", "city": "Amsterdam"},
        },
        "links": {"self": _EVENTS_URL % "8e9f0a1b-2c3d-4e4f-8a5b-6c7d8e9f0a12"},
    },
)

SOURCE = register(SourceType(
    id="atlassian:audit",
    title="Atlassian organization audit log",
    category="saas",
    connection=("pull",),
    default_format="jsonl",
    timestamp_paths=("attributes.time",),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
