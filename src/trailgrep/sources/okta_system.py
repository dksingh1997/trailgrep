"""Okta System Log events (`okta:system`)."""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from . import SourceType, register
from ._common import (FAILURE, SUCCESS, UNKNOWN, as_dict, as_list, country_code, dig, ecs,
                      email, first, ip, safe, text)

_OUTCOMES = {"SUCCESS": SUCCESS, "ALLOW": SUCCESS, "FAILURE": FAILURE, "DENY": FAILURE}


def _targets(event: Dict[str, Any]) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Return `(target user, resource name, resource type)` from the `target` list."""
    user = resource_name = resource_type = None
    for target in as_list(event.get("target")):
        target = as_dict(target)
        kind = text(target.get("type"))
        name = first(target.get("alternateId"), target.get("displayName"), target.get("id"))
        if name is None:
            continue
        if kind == "User":
            user = user or name
        elif resource_name is None:
            resource_name = first(target.get("displayName"), name)
            resource_type = kind
    return user, resource_name, resource_type


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one Okta LogEvent to the `ecs` object."""
    actor = as_dict(event.get("actor"))
    client = as_dict(event.get("client"))
    result = text(dig(event, "outcome", "result"))
    outcome = _OUTCOMES.get(result.upper(), UNKNOWN) if result else UNKNOWN
    target_user, resource_name, resource_type = _targets(event)
    reason = text(dig(event, "outcome", "reason"))
    return ecs({
        "event.action": text(event.get("eventType")),
        "event.outcome": outcome,
        "event.provider": "okta",
        "user.name": first(actor.get("alternateId"), actor.get("displayName")),
        "user.id": text(actor.get("id")),
        "user.email": email(actor.get("alternateId")),
        # Set for requests that were made with an API token.
        "user.access_key.id": text(dig(event, "transaction", "detail", "requestApiTokenId")),
        "user.target.name": target_user,
        "source.ip": ip(client.get("ipAddress")) or ip(dig(event, "request", "ipChain", 0, "ip")),
        # Okta names the country in words; the field holds the two-letter code.
        "source.geo.country_iso_code": country_code(
            dig(client, "geographicalContext", "country")),
        "user_agent.original": text(dig(client, "userAgent", "rawUserAgent")),
        "resource.name": resource_name,
        "resource.type": resource_type,
        "error.code": reason if outcome == FAILURE else None,
    })


SETUP = """\
1. Sign in to the Okta admin console as a super admin or a read-only admin. The System
   Log can be read with the read-only admin role, so prefer a dedicated service user
   that holds only that role.
2. Go to **Security > API > Tokens** and create a token. Copy it once; Okta does not
   show it again. The token inherits the permissions of the user who created it.
3. In Trailgrep add a pull source of type `okta:system`. Enter the Okta domain (for example
   `example.okta.com`, without `https://`) and the token.
4. Trailgrep polls the System Log every few minutes and keeps its place between polls. The
   first poll reads the last 24 hours.
5. Okta rate limits the log endpoint per organization. If other tools read the same
   log, expect Trailgrep to wait when the limit is reached.
"""

_CHROME = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
           "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "uuid": "9f8e7d6c-5b4a-4c3d-8e2f-1a0b9c8d7e6f",
        "published": "2026-12-20T10:02:11.314Z",
        "eventType": "user.session.start",
        "version": "0",
        "severity": "INFO",
        "legacyEventType": "core.user_auth.login_success",
        "displayMessage": "User login to Okta",
        "actor": {
            "id": "00u1abcdEFGHijklm5d7",
            "type": "User",
            "alternateId": "alice@example.com",
            "displayName": "Alice Example",
            "detailEntry": None,
        },
        "client": {
            "userAgent": {"rawUserAgent": _CHROME, "os": "Mac OS X", "browser": "CHROME"},
            "zone": "null",
            "device": "Computer",
            "id": None,
            "ipAddress": "198.51.100.24",
            "geographicalContext": {
                "city": "Dublin",
                "state": "Leinster",
                "country": "Ireland",
                "postalCode": "D02",
                "geolocation": {"lat": 53.3331, "lon": -6.2489},
            },
        },
        "outcome": {"result": "SUCCESS", "reason": None},
        "target": None,
        "transaction": {"type": "WEB", "id": "Zf3kq1example0001aaaa", "detail": {}},
        "debugContext": {
            "debugData": {"requestId": "Zf3kq1example0001aaaa", "requestUri": "/api/v1/authn",
                          "url": "/api/v1/authn?"}
        },
        "authenticationContext": {
            "authenticationProvider": None,
            "credentialProvider": None,
            "credentialType": None,
            "issuer": None,
            "externalSessionId": "102exampleSessionId0001",
            "interface": None,
            "authenticationStep": 0,
        },
        "securityContext": {
            "asNumber": 64496,
            "asOrg": "example broadband",
            "isp": "example broadband",
            "domain": "example.net",
            "isProxy": False,
        },
        "request": {
            "ipChain": [
                {
                    "ip": "198.51.100.24",
                    "geographicalContext": {"city": "Dublin", "state": "Leinster",
                                            "country": "Ireland", "postalCode": "D02",
                                            "geolocation": {"lat": 53.3331, "lon": -6.2489}},
                    "version": "V4",
                    "source": None,
                }
            ]
        },
    },
    {
        "uuid": "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "published": "2026-12-20T10:04:52.871Z",
        "eventType": "user.authentication.auth_via_mfa",
        "version": "0",
        "severity": "WARN",
        "legacyEventType": "core.user.factor.attempt_fail",
        "displayMessage": "Authentication of user via MFA",
        "actor": {
            "id": "00u2bcdeFGHIjklmn6e8",
            "type": "User",
            "alternateId": "bob@example.com",
            "displayName": "Bob Example",
            "detailEntry": None,
        },
        "client": {
            "userAgent": {"rawUserAgent": "python-requests/2.31.0", "os": "Unknown",
                          "browser": "UNKNOWN"},
            "zone": "null",
            "device": "Unknown",
            "id": None,
            "ipAddress": "203.0.113.80",
            "geographicalContext": {
                "city": None,
                "state": None,
                "country": "Netherlands",
                "postalCode": None,
                "geolocation": {"lat": 52.3824, "lon": 4.8995},
            },
        },
        "outcome": {"result": "FAILURE", "reason": "INVALID_CREDENTIALS"},
        "target": [
            {
                "id": "opf3cdefGHIJklmno7f9",
                "type": "AuthenticatorEnrollment",
                "alternateId": "unknown",
                "displayName": "Okta Verify",
                "detailEntry": {"methodTypeUsed": "Use Okta FastPass"},
            }
        ],
        "transaction": {"type": "WEB", "id": "Zf3kq1example0002bbbb", "detail": {}},
        "debugContext": {"debugData": {"factor": "SIGNED_NONCE",
                                       "requestUri": "/idp/idx/challenge/answer"}},
        "authenticationContext": {
            "authenticationProvider": None,
            "credentialProvider": None,
            "credentialType": None,
            "issuer": None,
            "externalSessionId": "idxExampleSession0002",
            "interface": None,
            "authenticationStep": 0,
        },
        "securityContext": {
            "asNumber": 64500,
            "asOrg": "example hosting",
            "isp": "example hosting",
            "domain": "example.org",
            "isProxy": True,
        },
        "request": {"ipChain": [{"ip": "203.0.113.80", "version": "V4", "source": None}]},
    },
    {
        "uuid": "1b2c3d4e-5f60-4b7c-9d8e-0f1a2b3c4d5e",
        "published": "2026-12-20T10:11:05.002Z",
        "eventType": "group.user_membership.add",
        "version": "0",
        "severity": "INFO",
        "legacyEventType": "core.user_group_member.user_add",
        "displayMessage": "Add user to group membership",
        "actor": {
            "id": "00u4defgHIJKlmnop8g0",
            "type": "User",
            "alternateId": "admin@example.com",
            "displayName": "Erin Admin",
            "detailEntry": None,
        },
        "client": {
            "userAgent": {"rawUserAgent": _CHROME, "os": "Mac OS X", "browser": "CHROME"},
            "zone": "null",
            "device": "Computer",
            "id": None,
            "ipAddress": "198.51.100.77",
            "geographicalContext": None,
        },
        "outcome": {"result": "SUCCESS", "reason": None},
        "target": [
            {
                "id": "00u2bcdeFGHIjklmn6e8",
                "type": "User",
                "alternateId": "bob@example.com",
                "displayName": "Bob Example",
                "detailEntry": None,
            },
            {
                "id": "00g5efghIJKLmnopq9h1",
                "type": "UserGroup",
                "alternateId": "unknown",
                "displayName": "Production Admins",
                "detailEntry": None,
            },
        ],
        "transaction": {"type": "WEB", "id": "Zf3kq1example0003cccc", "detail": {}},
        "debugContext": {"debugData": {
            "requestUri": "/api/v1/groups/00g5efghIJKLmnopq9h1/users/00u2bcdeFGHIjklmn6e8"}},
        "authenticationContext": {"externalSessionId": "102exampleSessionId0003",
                                  "authenticationStep": 0},
        "securityContext": {"asNumber": 64496, "asOrg": "example broadband",
                            "isp": "example broadband", "domain": "example.net",
                            "isProxy": False},
        "request": {"ipChain": [{"ip": "198.51.100.77", "version": "V4", "source": None}]},
    },
)

SOURCE = register(SourceType(
    id="okta:system",
    title="Okta System Log",
    category="identity",
    connection=("pull",),
    default_format="jsonl",
    timestamp_paths=("published",),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
