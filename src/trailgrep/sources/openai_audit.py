"""OpenAI organization audit logs (`openai:audit`).

Documentation:
https://developers.openai.com/api/reference/resources/admin/subresources/organization/subresources/audit_logs
https://developers.openai.com/api/docs/guides/admin-apis
"""

from __future__ import annotations

from typing import Any, Dict, Tuple

from . import SourceType, register
from ._common import FAILURE, SUCCESS, as_dict, country, dig, ecs, email, first, ip, safe, text


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one audit log object to the `ecs` object."""
    action = text(event.get("type"))
    failed = action is not None and action.endswith(".failed")
    actor = as_dict(event.get("actor"))
    session = as_dict(actor.get("session"))
    key = as_dict(actor.get("api_key"))
    user = as_dict(session.get("user")) or as_dict(key.get("user"))
    account = text(dig(key, "service_account", "id"))
    # The details of an event sit under a key named after its type.
    details = as_dict(event.get(action)) if action else {}
    project = as_dict(event.get("project"))
    resource = first(details.get("id"), project.get("name"), project.get("id"))
    address = text(user.get("email"))
    return ecs({
        "event.action": action,
        "event.outcome": (FAILURE if failed else SUCCESS) if action else None,
        "event.provider": "openai",
        "user.name": first(address, account, user.get("id")),
        "user.id": first(user.get("id"), account, key.get("id")),
        "user.email": email(address),
        "user.access_key.id": text(key.get("id")),
        "source.ip": ip(session.get("ip_address")),
        "source.geo.country_iso_code": country(dig(session, "ip_address_details", "country")),
        "user_agent.original": text(session.get("user_agent")),
        "resource.name": resource,
        "resource.type": action.split(".", 1)[0] if action and resource else None,
        "error.code": text(details.get("error_code")) if failed else None,
        "error.message": text(details.get("error_message")) if failed else None,
    })


SETUP = """\
1. Sign in to the OpenAI API platform as an owner of the organization and create an
   **Admin API key** in the organization settings. Only Admin API keys are accepted by
   the audit log endpoint; project API keys and service account keys are refused.
2. OpenAI's documentation does not describe a way to limit an Admin API key to
   reading audit logs: the key can also manage users, projects and keys. Create one
   only for this source, store it nowhere else and delete it when the source is
   removed. Its use shows up in the audit log itself.
3. In Trailgrep add a pull source of type `openai:audit` and enter the key.
4. If no events arrive, check in the organization settings that audit logging is
   turned on; events are recorded only from then on.
5. Trailgrep polls every few minutes, re-reads the last five minutes each time and keeps
   its place between polls. The first poll reads the last 24 hours.
"""

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "id": "audit_log-7Gh2kLm9PqRs__20261220",
        "type": "project.archived",
        "effective_at": 1797760046,
        "actor": {
            "type": "api_key",
            "api_key": {"id": "key_Zx81TtQ0aB", "type": "user",
                        "user": {"id": "user-4vN8sKd2", "email": "alice@example.com"}},
        },
        "project": {"id": "proj_abc", "name": "billing-assistant"},
        "project.archived": {"id": "proj_abc"},
    },
    {
        "id": "audit_log-2Bc5dEf8GhJk__20261220",
        "type": "api_key.updated",
        "effective_at": 1797761990,
        "actor": {
            "type": "session",
            "session": {
                "user": {"id": "user-9Qw3eRt6", "email": "bob@example.com"},
                "ip_address": "198.51.100.88",
                "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                              "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
                "ja3": "a497151ce4338a12c4418c44d375173e",
                "ja4": "q13d0313h3_55b375c5d22e_c7319ce65786",
                "ip_address_details": {"country": "US", "city": "San Francisco",
                                       "region": "California", "region_code": "CA",
                                       "asn": "64500", "latitude": "37.77490",
                                       "longitude": "-122.41940"},
            },
        },
        "api_key.updated": {"id": "key_Yh63MmP4cD",
                            "changes_requested": {"scopes": ["api.model.request"]}},
    },
    {
        "id": "audit_log-5Lm8nOp1QrSt__20261220",
        "type": "login.failed",
        "effective_at": 1797764412,
        "actor": {
            "type": "session",
            "session": {
                "user": {"id": "user-1Zx4cVb7", "email": "carol@example.com"},
                "ip_address": "203.0.113.140",
                "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                              "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 "
                              "Safari/605.1.15",
                "ip_address_details": {"country": "DE", "city": "Berlin", "region": "Berlin",
                                       "region_code": "BE", "asn": "64501",
                                       "latitude": "52.52000", "longitude": "13.40500"},
            },
        },
        "login.failed": {"error_code": "invalid_credentials",
                         "error_message": "The sign-in attempt was rejected."},
    },
)

SOURCE = register(SourceType(
    id="openai:audit",
    title="OpenAI audit logs",
    category="saas",
    connection=("pull",),
    default_format="jsonl",
    timestamp_paths=("effective_at",),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
