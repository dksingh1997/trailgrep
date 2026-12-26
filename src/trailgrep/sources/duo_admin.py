"""Cisco Duo administrator activity logs, Admin API v2 (`duo:admin`).

Also accepts records from the older administrator log (v1), where `action` is a plain
string and the actor is `username`.
"""

from __future__ import annotations

from typing import Any, Dict, Tuple

from . import SourceType, register
from ._common import (FAILURE, SUCCESS, UNKNOWN, as_dict, country_code, dig, ecs, email, first,
                      ip, safe, text)

_OUTCOMES = {"success": SUCCESS, "failure": FAILURE, "denied": FAILURE, "error": FAILURE}


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one activity log record to the `ecs` object."""
    actor = as_dict(event.get("actor"))
    target = as_dict(event.get("target"))
    action = event.get("action")
    action_name = text(action.get("name")) if isinstance(action, dict) else text(action)
    result = text(dig(event, "outcome", "result"))
    actor_name = first(actor.get("name"), event.get("username"))
    target_name = first(target.get("name"), event.get("object"))
    target_type = text(target.get("type"))
    return ecs({
        "event.action": action_name,
        # The v1 log has no outcome field; it only records changes that were made.
        "event.outcome": _OUTCOMES.get(result.lower(), UNKNOWN) if result else SUCCESS,
        "event.provider": "duo",
        "user.name": actor_name,
        "user.id": text(actor.get("key")),
        "user.email": email(actor_name),
        "user.target.name": target_name if target_type and "user" in target_type.lower() else None,
        "source.ip": ip(dig(event, "access_device", "ip", "address"))
                     or ip(dig(event, "access_device", "ip")),
        "source.geo.country_iso_code": country_code(
            dig(event, "access_device", "location", "country")),
        "resource.name": target_name,
        "resource.type": target_type,
    })


SETUP = """\
1. In the Duo Admin Panel open **Applications > Protect an Application** and add the
   **Admin API** application. Only an owner can do this.
2. Grant it the **Grant read log** permission and nothing else.
3. Copy the integration key, the secret key and the API host name
   (`api-XXXXXXXX.duosecurity.com`).
4. In Trailgrep add a pull source of type `duo:admin` and enter those three values. The
   same Admin API application can also feed a `duo:auth` source.
5. The activity log covers administrator sign-ins and changes to users, groups,
   policies, applications and devices.
"""

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "access_device": {
            "browser": "Chrome",
            "browser_version": "131.0.0.0",
            "ip": {"address": "198.51.100.77"},
            "location": {"city": "Dublin", "country": "Ireland", "state": "Leinster"},
            "os": "Mac OS X",
            "os_version": "15.1",
        },
        "action": {"details": None, "name": "user_update"},
        "activity_id": "1b2c3d4e-5f60-4b7c-9d8e-0f1a2b3c4d01",
        "actor": {
            "details": "{\"created\": \"2025-03-04T09:00:00.000000+00:00\", "
                       "\"last_login\": \"2026-12-20T10:01:12.000000+00:00\", "
                       "\"status\": \"Active\"}",
            "key": "DEEXAMPLE0000000001",
            "name": "Erin Admin",
            "type": "admin",
        },
        "akey": "DAEXAMPLE0000000001",
        "application": None,
        "old_target": None,
        "outcome": {"result": "SUCCESS"},
        "target": {
            "details": "{\"status\": \"Bypass\"}",
            "key": "DUEXAMPLE0000000002",
            "name": "bob",
            "type": "user",
        },
        "ts": "2026-12-20T10:31:45.304000+00:00",
    },
    {
        "access_device": {
            "browser": "Firefox",
            "browser_version": "133.0",
            "ip": {"address": "203.0.113.80"},
            "location": {"city": "Amsterdam", "country": "Netherlands", "state": "North Holland"},
            "os": "Windows",
            "os_version": "10",
        },
        "action": {"details": "{\"error\": \"Incorrect password\"}", "name": "admin_login_error"},
        "activity_id": "1b2c3d4e-5f60-4b7c-9d8e-0f1a2b3c4d02",
        "actor": {
            "details": None,
            "key": "DEEXAMPLE0000000001",
            "name": "admin@example.com",
            "type": "admin",
        },
        "akey": "DAEXAMPLE0000000001",
        "application": None,
        "old_target": None,
        "outcome": {"result": "FAILURE"},
        "target": None,
        "ts": "2026-12-20T10:33:02.118000+00:00",
    },
    {
        "action": "integration_create",
        "description": "{\"name\": \"Example SSO\", \"type\": \"Generic SAML Service Provider\"}",
        "eventtype": "administrator",
        "host": "api-0a1b2c3d.duosecurity.com",
        "isotimestamp": "2026-12-20T10:34:40+00:00",
        "object": "Example SSO",
        "timestamp": 1797762880,
        "username": "Erin Admin",
    },
)

SOURCE = register(SourceType(
    id="duo:admin",
    title="Cisco Duo administrator activity",
    category="identity",
    connection=("pull",),
    default_format="jsonl",
    timestamp_paths=("ts", "isotimestamp", "timestamp"),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
