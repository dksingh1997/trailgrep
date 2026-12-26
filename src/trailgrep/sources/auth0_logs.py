"""Auth0 tenant log events from a log stream (`auth0:logs`).

A log stream posts `{"log_id": ..., "data": {...}}` records; the Management API returns
the inner object on its own. Both are accepted.
"""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from . import SourceType, register
from ._common import FAILURE, SUCCESS, UNKNOWN, country, dig, ecs, email, first, ip, safe, text

# Event type codes that do not follow the "s... succeeds, f... fails" convention.
_BLOCKED_PREFIXES = ("limit_", "pwd_leak", "signup_pwd_leak", "reset_pwd_leak")


def _outcome(code: Optional[str]) -> Optional[str]:
    """Auth0 type codes start with `s` for success and `f` for failure (`s`, `fp`, `seacft`)."""
    if code is None:
        return None
    lowered = code.lower()
    if lowered.startswith(_BLOCKED_PREFIXES):
        return FAILURE
    if lowered.startswith("sys_"):
        return UNKNOWN
    if lowered.startswith("s"):
        return SUCCESS
    if lowered.startswith("f"):
        return FAILURE
    return UNKNOWN


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one Auth0 log event to the `ecs` object."""
    data = event.get("data") if isinstance(event.get("data"), dict) else event
    code = text(data.get("type"))
    outcome = _outcome(code)
    client = text(data.get("client_name"))
    user = first(data.get("user_name"), data.get("user_id"))
    return ecs({
        "event.action": code,
        "event.outcome": outcome,
        "event.provider": "auth0",
        "user.name": user,
        "user.id": text(data.get("user_id")),
        "user.email": email(data.get("user_name")),
        "source.ip": ip(data.get("ip")),
        "source.geo.country_iso_code": country(dig(data, "location_info", "country_code")),
        "user_agent.original": text(data.get("user_agent")),
        "resource.name": first(client, data.get("client_id")),
        "resource.type": "application" if first(client, data.get("client_id")) else None,
        "error.message": text(data.get("description")) if outcome == FAILURE else None,
    })


SETUP = """\
1. In the Auth0 dashboard open **Monitoring > Streams** and create a stream of type
   **Custom Webhook**.
2. In Trailgrep create a push receiver of type `auth0:logs` and copy its URL and token.
3. In the stream settings paste the receiver URL as the payload URL, put
   `Bearer <token>` in the authorization token field, and choose the content format
   **JSON Lines**.
4. Leave the event filter empty to send everything, or pick categories if you want to
   reduce volume.
5. Save, then use Auth0's **Health** tab for the stream to confirm deliveries succeed.
"""

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "log_id": "90020261220102400111222333444555666777888999000111",
        "data": {
            "date": "2026-12-20T10:24:00.118Z",
            "type": "s",
            "description": "",
            "connection": "Username-Password-Authentication",
            "connection_id": "con_ExAmPlE0000001",
            "client_id": "ExampleClientId0000000000000001",
            "client_name": "Example Customer Portal",
            "ip": "198.51.100.24",
            "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
                          "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            "details": {"prompts": [], "completedAt": 1797764640118, "elapsedTime": None},
            "hostname": "example-tenant.eu.auth0.com",
            "user_id": "auth0|64a0b1c2d3e4f5a6b7c8d9e0",
            "user_name": "alice@example.com",
            "strategy": "auth0",
            "strategy_type": "database",
            "location_info": {"country_code": "IE", "city_name": "Dublin",
                              "time_zone": "Europe/Dublin", "continent_code": "EU"},
            "log_id": "90020261220102400111222333444555666777888999000111",
            "tenant_name": "example-tenant",
        },
    },
    {
        "log_id": "90020261220102618111222333444555666777888999000222",
        "data": {
            "date": "2026-12-20T10:26:18.640Z",
            "type": "fp",
            "description": "Wrong email or password.",
            "connection": "Username-Password-Authentication",
            "connection_id": "con_ExAmPlE0000001",
            "client_id": "ExampleClientId0000000000000001",
            "client_name": "Example Customer Portal",
            "ip": "203.0.113.80",
            "user_agent": "python-requests/2.31.0",
            "details": {"error": {"message": "Wrong email or password."}},
            "hostname": "example-tenant.eu.auth0.com",
            "user_id": "auth0|64a0b1c2d3e4f5a6b7c8d9e1",
            "user_name": "bob@example.com",
            "strategy": "auth0",
            "strategy_type": "database",
            "location_info": {"country_code": "NL", "city_name": "Amsterdam",
                              "time_zone": "Europe/Amsterdam", "continent_code": "EU"},
            "log_id": "90020261220102618111222333444555666777888999000222",
            "tenant_name": "example-tenant",
        },
    },
    {
        "log_id": "90020261220102901111222333444555666777888999000333",
        "data": {
            "date": "2026-12-20T10:29:01.007Z",
            "type": "limit_wc",
            "description": "User (bob@example.com) attempted to login too many times. "
                           "Blocked for this IP.",
            "connection": "Username-Password-Authentication",
            "client_id": "ExampleClientId0000000000000001",
            "client_name": "Example Customer Portal",
            "ip": "203.0.113.80",
            "user_agent": "python-requests/2.31.0",
            "user_name": "bob@example.com",
            "strategy": "auth0",
            "strategy_type": "database",
            "log_id": "90020261220102901111222333444555666777888999000333",
            "tenant_name": "example-tenant",
        },
    },
)

SOURCE = register(SourceType(
    id="auth0:logs",
    title="Auth0 logs",
    category="identity",
    connection=("push",),
    default_format="jsonl",
    timestamp_paths=("data.date", "date"),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
