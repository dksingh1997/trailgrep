"""1Password Events API records (`1password:events`).

The Events API has three feeds with different shapes: sign-in attempts, item usages and
audit events. One source type covers all three; normalize tells them apart by their
fields.
"""

from __future__ import annotations

from typing import Any, Dict, Tuple

from . import SourceType, register
from ._common import FAILURE, SUCCESS, as_dict, country, dig, ecs, email, first, ip, safe, text

_SIGNIN_OK = ("success", "firewall_reported_success")


def _user(user: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "user.name": first(user.get("email"), user.get("name"), user.get("uuid")),
        "user.id": text(user.get("uuid")),
        "user.email": email(user.get("email")),
    }


def _signin(event: Dict[str, Any]) -> Dict[str, Any]:
    category = text(event.get("category"))
    failed = category is not None and category not in _SIGNIN_OK
    fields = _user(as_dict(event.get("target_user")))
    fields.update({
        "event.action": first(event.get("type"), category),
        "event.outcome": FAILURE if failed else SUCCESS,
        "error.code": first(event.get("type"), category) if failed else None,
    })
    return fields


def _item_usage(event: Dict[str, Any]) -> Dict[str, Any]:
    fields = _user(as_dict(event.get("user")))
    fields.update({
        "event.action": first(event.get("action"), "item_usage"),
        "event.outcome": SUCCESS,
        "resource.name": text(event.get("item_uuid")),
        "resource.type": "item",
    })
    return fields


def _audit(event: Dict[str, Any]) -> Dict[str, Any]:
    actor = as_dict(event.get("actor_details"))
    fields = _user(actor)
    affected = as_dict(event.get("aux_details"))
    fields.update({
        "user.name": fields["user.name"] or text(event.get("actor_uuid")),
        "user.id": fields["user.id"] or text(event.get("actor_uuid")),
        "event.action": text(event.get("action")),
        "event.outcome": SUCCESS,
        "user.target.name": first(affected.get("email"), affected.get("name")),
        "resource.name": first(dig(event, "object_details", "name"), event.get("object_uuid")),
        "resource.type": text(event.get("object_type")),
    })
    return fields


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one Events API record to the `ecs` object."""
    if "target_user" in event or "category" in event:
        fields = _signin(event)
    elif "item_uuid" in event:
        fields = _item_usage(event)
    else:
        fields = _audit(event)
    fields.update({
        "event.provider": "1password",
        "source.ip": ip(dig(event, "client", "ip_address")) or ip(dig(event, "session", "ip")),
        "source.geo.country_iso_code": country(event.get("country"))
                                       or country(dig(event, "location", "country")),
    })
    return ecs(fields)


SETUP = """\
1. The Events API needs a 1Password Business account. Sign in as an owner or
   administrator and open **Integrations > Directory**.
2. Under Events Reporting choose **Other**, give the integration a name, and issue a
   bearer token. Tick the three event types: sign-in attempts, item usage and audit
   events. Choose an expiry that matches your rotation policy.
3. Copy the token; it is shown once.
4. In Trailgrep add a pull source of type `1password:events`. Enter the token and the
   Events API URL for your region: `https://events.1password.com`,
   `https://events.1password.ca`, `https://events.1password.eu` or
   `https://events.ent.1password.com`.
5. 1Password never sends item contents, only that an item was used and by whom.
"""

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "uuid": "EXAMPLESIGNIN00000000000A1",
        "session_uuid": "EXAMPLESESSION0000000000A1",
        "timestamp": "2026-12-20T10:25:00.119308321Z",
        "country": "IE",
        "category": "success",
        "type": "credentials_ok",
        "details": None,
        "target_user": {
            "uuid": "EXAMPLEUSERALICE00000000A1",
            "name": "Alice Example",
            "email": "alice@example.com",
        },
        "client": {
            "app_name": "1Password Browser Extension",
            "app_version": "20290",
            "platform_name": "Chrome",
            "platform_version": "131.0.0.0",
            "os_name": "MacOSX",
            "os_version": "15.1",
            "ip_address": "198.51.100.24",
        },
        "location": {"country": "IE", "region": "Leinster", "city": "Dublin",
                     "latitude": 53.3331, "longitude": -6.2489},
    },
    {
        "uuid": "EXAMPLESIGNIN00000000000B2",
        "session_uuid": "EXAMPLESESSION0000000000B2",
        "timestamp": "2026-12-20T10:27:33.804112007Z",
        "country": "NL",
        "category": "credentials_failed",
        "type": "password_secret_bad",
        "details": None,
        "target_user": {
            "uuid": "EXAMPLEUSERBOB0000000000B2",
            "name": "Bob Example",
            "email": "bob@example.com",
        },
        "client": {
            "app_name": "1Password CLI",
            "app_version": "2030001",
            "platform_name": "",
            "platform_version": "",
            "os_name": "Linux",
            "os_version": "6.8",
            "ip_address": "203.0.113.80",
        },
        "location": {"country": "NL", "region": "North Holland", "city": "Amsterdam",
                     "latitude": 52.3824, "longitude": 4.8995},
    },
    {
        "uuid": "EXAMPLEITEMUSAGE00000000C3",
        "timestamp": "2026-12-20T10:28:10.250000000Z",
        "used_version": 25,
        "vault_uuid": "EXAMPLEVAULT000000000000C3",
        "item_uuid": "EXAMPLEITEM0000000000000C3",
        "action": "reveal",
        "user": {
            "uuid": "EXAMPLEUSERALICE00000000A1",
            "name": "Alice Example",
            "email": "alice@example.com",
        },
        "client": {
            "app_name": "1Password for Mac",
            "app_version": "81066022",
            "platform_name": "",
            "platform_version": "",
            "os_name": "MacOSX",
            "os_version": "15.1",
            "ip_address": "198.51.100.24",
        },
        "location": {"country": "IE", "region": "Leinster", "city": "Dublin",
                     "latitude": 53.3331, "longitude": -6.2489},
    },
    {
        "uuid": "EXAMPLEAUDITEVENT0000000D4",
        "timestamp": "2026-12-20T10:30:44.971000000Z",
        "actor_uuid": "EXAMPLEUSERERIN000000000D4",
        "actor_details": {
            "uuid": "EXAMPLEUSERERIN000000000D4",
            "name": "Erin Admin",
            "email": "admin@example.com",
        },
        "action": "join",
        "object_type": "gm",
        "object_uuid": "EXAMPLEGROUPOWNERS000000D4",
        "object_details": {"uuid": "EXAMPLEGROUPOWNERS000000D4", "name": "Owners"},
        "aux_id": 1000042,
        "aux_uuid": "EXAMPLEUSERBOB0000000000B2",
        "aux_details": {
            "uuid": "EXAMPLEUSERBOB0000000000B2",
            "name": "Bob Example",
            "email": "bob@example.com",
        },
        "aux_info": "A",
        "session": {
            "uuid": "EXAMPLESESSION0000000000D4",
            "login_time": "2026-12-20T10:01:12.000000000Z",
            "device_uuid": "exampledevice0000000000000",
            "ip": "198.51.100.77",
        },
        "location": {"country": "IE", "region": "Leinster", "city": "Dublin",
                     "latitude": 53.3331, "longitude": -6.2489},
    },
)

SOURCE = register(SourceType(
    id="1password:events",
    title="1Password events",
    category="identity",
    connection=("pull",),
    default_format="jsonl",
    timestamp_paths=("timestamp",),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
