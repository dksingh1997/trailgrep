"""Cisco Duo authentication logs, Admin API v2 (`duo:auth`)."""

from __future__ import annotations

from typing import Any, Dict, Tuple

from . import SourceType, register
from ._common import (FAILURE, SUCCESS, UNKNOWN, as_dict, country_code, dig, ecs, email, first,
                      ip, safe, text)

_OUTCOMES = {"success": SUCCESS, "denied": FAILURE, "failure": FAILURE, "fraud": FAILURE,
             "error": FAILURE}


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one authentication log record to the `ecs` object."""
    user = as_dict(event.get("user"))
    result = text(event.get("result"))
    outcome = _OUTCOMES.get(result.lower(), UNKNOWN) if result else UNKNOWN
    application = text(dig(event, "application", "name"))
    return ecs({
        "event.action": first(event.get("event_type"), "authentication"),
        "event.outcome": outcome,
        "event.provider": "duo",
        "user.name": first(user.get("name"), event.get("email")),
        "user.id": text(user.get("key")),
        "user.email": email(event.get("email")),
        "source.ip": ip(dig(event, "access_device", "ip")),
        "source.geo.country_iso_code": country_code(
            dig(event, "access_device", "location", "country")),
        "resource.name": application,
        "resource.type": "application" if application else None,
        # `reason` explains a denial, for example `invalid_passcode` or `user_marked_fraud`.
        "error.code": text(event.get("reason")) if outcome == FAILURE else None,
    })


SETUP = """\
1. In the Duo Admin Panel open **Applications > Protect an Application** and add the
   **Admin API** application. Only an owner can do this.
2. Grant it the **Grant read log** permission and nothing else.
3. Copy the integration key, the secret key and the API host name
   (`api-XXXXXXXX.duosecurity.com`).
4. In Trailgrep add a pull source of type `duo:auth` and enter those three values. Add a
   second source of type `duo:admin` with the same values if you also want
   administrator and activity events.
5. Duo makes authentication records available about two minutes after the event, so
   Trailgrep reads up to two minutes behind the present.
"""

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "access_device": {
            "browser": "Chrome",
            "browser_version": "131.0.0.0",
            "flash_version": "uninstalled",
            "hostname": None,
            "ip": "198.51.100.24",
            "is_encryption_enabled": True,
            "is_firewall_enabled": True,
            "is_password_set": True,
            "java_version": "uninstalled",
            "location": {"city": "Dublin", "country": "Ireland", "state": "Leinster"},
            "os": "Mac OS X",
            "os_version": "15.1",
            "security_agents": [],
        },
        "alias": "",
        "application": {"key": "DIEXAMPLE0000000001", "name": "Example VPN"},
        "auth_device": {
            "ip": "198.51.100.30",
            "key": "DPEXAMPLE0000000001",
            "location": {"city": "Dublin", "country": "Ireland", "state": "Leinster"},
            "name": "+12025550143",
        },
        "email": "alice@example.com",
        "event_type": "authentication",
        "factor": "duo_push",
        "isotimestamp": "2026-12-20T10:20:00.000000+00:00",
        "ood_software": None,
        "reason": "user_approved",
        "result": "success",
        "timestamp": 1797762000,
        "trusted_endpoint_status": "not trusted",
        "txid": "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c01",
        "user": {"groups": ["Example Engineering"], "key": "DUEXAMPLE0000000001", "name": "alice"},
    },
    {
        "access_device": {
            "browser": None,
            "browser_version": None,
            "hostname": None,
            "ip": "203.0.113.80",
            "location": {"city": "Amsterdam", "country": "Netherlands", "state": "North Holland"},
            "os": None,
            "os_version": None,
        },
        "alias": "",
        "application": {"key": "DIEXAMPLE0000000001", "name": "Example VPN"},
        "auth_device": {
            "ip": None,
            "key": "DPEXAMPLE0000000002",
            "location": {"city": None, "country": None, "state": None},
            "name": "+12025550187",
        },
        "email": "bob@example.com",
        "event_type": "authentication",
        "factor": "duo_push",
        "isotimestamp": "2026-12-20T10:21:05.000000+00:00",
        "ood_software": None,
        "reason": "user_marked_fraud",
        "result": "fraud",
        "timestamp": 1797762065,
        "trusted_endpoint_status": "unknown",
        "txid": "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c02",
        "user": {"groups": [], "key": "DUEXAMPLE0000000002", "name": "bob"},
    },
)

SOURCE = register(SourceType(
    id="duo:auth",
    title="Cisco Duo authentication logs",
    category="identity",
    connection=("pull",),
    default_format="jsonl",
    timestamp_paths=("isotimestamp", "timestamp"),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
