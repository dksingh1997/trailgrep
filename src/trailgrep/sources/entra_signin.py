"""Microsoft Entra ID sign-in logs (`entra:signin`).

Documentation:
https://learn.microsoft.com/en-us/graph/api/signin-list
https://learn.microsoft.com/en-us/graph/api/resources/signin
https://learn.microsoft.com/en-us/entra/identity/monitoring-health/howto-analyze-activity-logs-with-microsoft-graph
"""

from __future__ import annotations

from typing import Any, Dict, Tuple

from . import SourceType, register
from ._common import (FAILURE, SUCCESS, UNKNOWN, as_dict, country, ecs, email, first, integer,
                      ip, safe, text)


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one sign-in record to the `ecs` object."""
    status = as_dict(event.get("status"))
    code = integer(status.get("errorCode"))
    outcome = UNKNOWN if code is None else (SUCCESS if code == 0 else FAILURE)
    failed = outcome == FAILURE
    name = text(event.get("userPrincipalName"))
    resource = first(event.get("resourceDisplayName"), event.get("appDisplayName"))
    return ecs({
        "event.action": "sign-in",
        "event.outcome": outcome,
        "event.provider": "entra",
        "user.name": first(name, event.get("userDisplayName")),
        "user.id": text(event.get("userId")),
        "user.email": email(name),
        "source.ip": ip(event.get("ipAddress")),
        "source.geo.country_iso_code": country(as_dict(event.get("location"))
                                               .get("countryOrRegion")),
        "user_agent.original": text(event.get("userAgent")),
        "resource.name": resource,
        "resource.type": "application" if resource else None,
        "error.code": str(code) if failed else None,
        "error.message": text(status.get("failureReason")) if failed else None,
    })


SETUP = """\
1. Sign-in logs can be read through Microsoft Graph only in a tenant with a Microsoft
   Entra ID P1 or P2 licence. Without one, Microsoft answers 403.
2. In the Microsoft Entra admin center open **Entra ID > App registrations > New
   registration**. Name it, keep it single tenant and register it. Copy the
   **Application (client) ID** and the **Directory (tenant) ID** from its overview.
3. Open **API permissions > Add a permission > Microsoft Graph > Application
   permissions** and add `AuditLog.Read.All`. Remove the default `User.Read`. Then
   choose **Grant admin consent**. This needs a Privileged Role Administrator or a
   Global Administrator. `AuditLog.Read.All` is read-only and is the least privileged
   permission Microsoft lists for sign-in logs.
4. Optional: add `Policy.Read.ConditionalAccess` (also read-only) if the events should
   carry the Conditional Access policies that were applied. Without it Microsoft
   leaves that list out.
5. Open **Certificates & secrets > New client secret**, choose an expiry and copy the
   secret **Value** (not the secret ID). It is shown once. Note the expiry date: the
   source stops when the secret expires.
6. In Trailgrep add a pull source of type `entra:signin` with the tenant ID, the client ID
   and the client secret. The same app registration can serve `entra:audit`.
7. Trailgrep polls every few minutes, re-reads the last 30 minutes each time to catch
   records Microsoft publishes late, and keeps its place between polls. The first
   poll reads the last 24 hours. Only interactive sign-ins and successful federated
   sign-ins are in this log; non-interactive and service principal sign-ins are not.
"""

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "id": "66ea54eb-6301-4ee5-be62-ff5a759b0100",
        "createdDateTime": "2026-12-20T09:14:13Z",
        "userDisplayName": "Alice Example",
        "userPrincipalName": "alice@example.com",
        "userId": "4c3b2a19-0f8e-4d7c-b6a5-0123456789ab",
        "appId": "de8bc8b5-d9f9-48b1-a8ad-b748da725064",
        "appDisplayName": "Graph Explorer",
        "ipAddress": "198.51.100.24",
        "clientAppUsed": "Browser",
        "correlationId": "d79f5bee-5860-4832-928f-3133e22ae912",
        "conditionalAccessStatus": "success",
        "isInteractive": True,
        "riskDetail": "none",
        "riskLevelAggregated": "none",
        "riskLevelDuringSignIn": "none",
        "riskState": "none",
        "riskEventTypes": [],
        "resourceDisplayName": "Microsoft Graph",
        "resourceId": "00000003-0000-0000-c000-000000000000",
        "status": {"errorCode": 0, "failureReason": "Other.", "additionalDetails": None},
        "deviceDetail": {"deviceId": "", "displayName": None, "operatingSystem": "Windows 10",
                         "browser": "Edge 120.0.0", "isCompliant": False, "isManaged": False,
                         "trustType": None},
        "location": {"city": "Redmond", "state": "Washington", "countryOrRegion": "US",
                     "geoCoordinates": {"altitude": None, "latitude": 47.68,
                                        "longitude": -122.12}},
        "appliedConditionalAccessPolicies": [],
    },
    {
        "id": "b0a8d9c7-1e2f-4a3b-9c4d-5e6f70819200",
        "createdDateTime": "2026-12-20T09:20:41Z",
        "userDisplayName": "Bob Example",
        "userPrincipalName": "bob@example.com",
        "userId": "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d",
        "appId": "c44b4083-3bb0-49c1-b47d-974e53cbdf3c",
        "appDisplayName": "Azure Portal",
        "ipAddress": "203.0.113.77",
        "clientAppUsed": "Browser",
        "correlationId": "5d295fd1-7a4c-4b9e-8f5e-0c1d2e3f4a5b",
        "conditionalAccessStatus": "notApplied",
        "isInteractive": True,
        "riskDetail": "none",
        "riskLevelAggregated": "medium",
        "riskLevelDuringSignIn": "medium",
        "riskState": "atRisk",
        "riskEventTypes": ["unfamiliarFeatures"],
        "resourceDisplayName": "Windows Azure Service Management API",
        "resourceId": "797f4846-ba00-4fd7-ba43-dac1f8f63013",
        "status": {"errorCode": 50126,
                   "failureReason": "Error validating credentials due to invalid username "
                                    "or password.",
                   "additionalDetails": "The user didn't enter the right credentials."},
        "deviceDetail": {"deviceId": "", "displayName": None, "operatingSystem": "MacOs",
                         "browser": "Chrome 131.0.0", "isCompliant": False, "isManaged": False,
                         "trustType": None},
        "location": {"city": "Lyon", "state": "Rhone", "countryOrRegion": "FR",
                     "geoCoordinates": {"altitude": None, "latitude": 45.76,
                                        "longitude": 4.83}},
        "appliedConditionalAccessPolicies": [],
    },
)

SOURCE = register(SourceType(
    id="entra:signin",
    title="Microsoft Entra ID sign-in logs",
    category="identity",
    connection=("pull",),
    default_format="jsonl",
    timestamp_paths=("createdDateTime",),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
    # What a diagnostic setting writes to a storage account has other field names.
    files_instead="azure:signin",
))
