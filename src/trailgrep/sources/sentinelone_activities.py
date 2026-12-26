"""SentinelOne management console activities (`sentinelone:activities`)."""

from __future__ import annotations

from typing import Any, Dict, Tuple

from . import SourceType, register
from ._common import FAILURE, UNKNOWN, as_dict, ecs, email, first, ip, safe, text


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one activity to the `ecs` object.

    SentinelOne identifies the kind of activity by a number (`activityType`) and
    describes it in a sentence, so the action is that number as a string.
    """
    data = as_dict(event.get("data"))
    description = first(event.get("primaryDescription"), event.get("description"))
    # The API has no outcome field. A description that says "failed" is the only signal.
    failed = description is not None and "failed" in description.lower()
    user = first(data.get("username"), data.get("userName"), data.get("byUser"))
    host = first(data.get("computerName"), event.get("agentId"))
    site = first(event.get("siteName"), data.get("siteName"))
    return ecs({
        "event.action": text(event.get("activityType")),
        "event.outcome": FAILURE if failed else UNKNOWN,
        "event.provider": "sentinelone",
        "user.name": user,
        "user.id": text(event.get("userId")),
        "user.email": email(user),
        "source.ip": ip(data.get("ipAddress")) or ip(data.get("externalIp")),
        "resource.name": host or site,
        "resource.type": ("agent" if host else "site") if (host or site) else None,
        "error.message": description if failed else None,
    })


SETUP = """\
1. In the SentinelOne console create a **service user** under **Settings > Users >
   Service Users** with the Viewer role, scoped to the account or sites you want.
2. Generate an API token for that service user and copy it. Tokens expire, so note the
   date.
3. Note your console host name, for example `example.sentinelone.net`.
4. In Trailgrep add a pull source of type `sentinelone:activities` and enter the host name
   and the token. Add a second source of type `sentinelone:threats` with the same
   values to collect threats.
5. Activities cover console sign-ins, policy and exclusion changes, agent actions and
   mitigation steps.
"""

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "id": "1890000000000000001",
        "activityType": 27,
        "primaryDescription": "The management user Alice Example logged in to the "
                              "management console.",
        "secondaryDescription": None,
        "createdAt": "2026-12-20T10:35:00.123456Z",
        "updatedAt": "2026-12-20T10:35:00.120010Z",
        "accountId": "1700000000000000001",
        "accountName": "Example Corp",
        "siteId": None,
        "siteName": None,
        "groupId": None,
        "groupName": None,
        "agentId": None,
        "agentUpdatedVersion": None,
        "hash": None,
        "osFamily": None,
        "threatId": None,
        "userId": "1800000000000000001",
        "comments": None,
        "data": {
            "accountName": "Example Corp",
            "fullScopeDetails": "Account Example Corp",
            "role": "Admin",
            "scopeLevel": "Account",
            "scopeName": "Example Corp",
            "source": "mgmt",
            "userScope": "account",
            "username": "Alice Example",
            "ipAddress": "198.51.100.24",
        },
    },
    {
        "id": "1890000000000000002",
        "activityType": 133,
        "primaryDescription": "A user failed to log in to the management console from "
                              "203.0.113.80.",
        "secondaryDescription": None,
        "createdAt": "2026-12-20T10:37:42.650112Z",
        "updatedAt": "2026-12-20T10:37:42.648870Z",
        "accountId": "1700000000000000001",
        "accountName": "Example Corp",
        "siteId": None,
        "siteName": None,
        "groupId": None,
        "groupName": None,
        "agentId": None,
        "hash": None,
        "osFamily": None,
        "threatId": None,
        "userId": None,
        "comments": None,
        "data": {
            "accountName": "Example Corp",
            "source": "mgmt",
            "username": "bob@example.com",
            "ipAddress": "203.0.113.80",
            "reason": "Invalid credentials",
        },
    },
    {
        "id": "1890000000000000003",
        "activityType": 61,
        "primaryDescription": "The management user Erin Admin issued a disconnect from "
                              "network command to the agent LAPTOP-EXAMPLE01.",
        "secondaryDescription": None,
        "createdAt": "2026-12-20T10:44:09.004300Z",
        "updatedAt": "2026-12-20T10:44:09.001200Z",
        "accountId": "1700000000000000001",
        "accountName": "Example Corp",
        "siteId": "1710000000000000001",
        "siteName": "Dublin office",
        "groupId": "1720000000000000001",
        "groupName": "Laptops",
        "agentId": "1730000000000000001",
        "osFamily": "windows",
        "threatId": None,
        "userId": "1800000000000000009",
        "data": {
            "computerName": "LAPTOP-EXAMPLE01",
            "username": "Erin Admin",
            "siteName": "Dublin office",
            "groupName": "Laptops",
            "uuid": "0a1b2c3d4e5f60718293a4b5c6d7e8f9",
        },
    },
)

SOURCE = register(SourceType(
    id="sentinelone:activities",
    title="SentinelOne activities",
    category="endpoint",
    connection=("pull",),
    default_format="jsonl",
    timestamp_paths=("createdAt",),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
