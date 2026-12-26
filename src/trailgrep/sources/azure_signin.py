"""Microsoft Entra ID sign-in logs, exported to a storage account (`azure:signin`).

A diagnostic setting on the Entra tenant writes every sign-in as a JSON record: who
signed in, to which application, from where, and `resultType`, which is `0` for a
success and a Microsoft Entra error code otherwise. The same record shape arrives
through Event Hubs, wrapped in `{"records": [...]}`.
Schema: https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-sign-in-log-activity-details
"""

from __future__ import annotations

from typing import Any, Dict, Tuple

from . import SourceType, register
from ._common import (FAILURE, SUCCESS, as_dict, country, dig, ecs, email, first, ip,
                      json_object, safe, text)

_PROVIDER = "Microsoft.aadiam"


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one sign-in record to the `ecs` object."""
    properties = event.get("properties")
    if isinstance(properties, str):  # some exports keep the object as JSON text
        properties = json_object(properties)
    properties = as_dict(properties)
    result = first(event.get("resultType"), dig(properties, "status", "errorCode"))
    if result is None and not properties:
        return {}
    outcome = None
    if result is not None:
        outcome = SUCCESS if result == "0" else FAILURE
    principal = first(properties.get("userPrincipalName"),
                      properties.get("servicePrincipalName"))
    application = first(properties.get("resourceDisplayName"),
                        properties.get("appDisplayName"))
    return ecs({
        "event.action": first(event.get("operationName"), event.get("category")),
        "event.outcome": outcome,
        "event.provider": _PROVIDER,
        "user.name": first(principal, properties.get("userDisplayName"),
                           event.get("identity")),
        "user.id": first(properties.get("userId"), properties.get("servicePrincipalId")),
        "user.email": email(principal),
        "source.ip": ip(event.get("callerIpAddress")) or ip(properties.get("ipAddress")),
        "source.geo.country_iso_code": (
            country(dig(properties, "location", "countryOrRegion"))
            or country(event.get("location"))),
        "user_agent.original": text(properties.get("userAgent")),
        "cloud.provider": "azure",
        "cloud.account.id": first(event.get("tenantId"), properties.get("resourceTenantId")),
        "resource.name": application,
        "resource.type": "application" if application else None,
        "error.code": result if outcome == FAILURE else None,
        "error.message": first(event.get("resultDescription"),
                               dig(properties, "status", "failureReason"))
        if outcome == FAILURE else None,
    })


SETUP = """\
1. In the Microsoft Entra admin center open **Monitoring & health > Diagnostic
   settings** and add a setting. Sign-in logs need a Microsoft Entra ID P1 or P2
   license on the tenant.
2. Tick `SignInLogs`. Add `NonInteractiveUserSignInLogs`,
   `ServicePrincipalSignInLogs` and `ManagedIdentitySignInLogs` if you want token
   refreshes and workload sign-ins as well; they are much larger.
3. Choose **Archive to a storage account**. Azure writes one container per category
   (`insights-logs-signinlogs`, `insights-logs-noninteractiveusersigninlogs`, ...)
   with one blob per hour, `tenantId=<id>/y=2026/m=12/d=20/h=11/m=00/PT1H.json`, that
   holds one JSON record per line.
4. Trailgrep reads the containers directly: each hourly blob once, ten minutes after its
   hour is over, so these events are searchable 10 to 70 minutes after Azure wrote
   them. For less delay stream to an event hub and forward its `{"records": [...]}`
   batches to a Trailgrep push receiver; Trailgrep unwraps `records` itself.
5. In Trailgrep add a connection of type `azure:signin`. For the storage account, choose
   Azure Blob Storage and enter the account, the container and a SAS token that may
   read and list it. For an event hub, choose HTTP push.
6. A non-zero `resultType` is reported as a failure. Some codes are interruptions,
   not refusals, for example a prompt for more information; filter on
   `ecs.error.code` to tell them apart.
"""

# Microsoft's page describes the fields of a sign-in record but the JSON of the storage
# export is not printed there, so these samples are written from the documented fields
# of the `SignInLogs` and `ServicePrincipalSignInLogs` categories.
SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "time": "2026-12-20T12:20:14.3312917Z",
        "resourceId": "/tenants/11111111-2222-3333-4444-555555555555/providers/Microsoft.aadiam",
        "operationName": "Sign-in activity",
        "operationVersion": "1.0",
        "category": "SignInLogs",
        "tenantId": "11111111-2222-3333-4444-555555555555",
        "resultType": "0",
        "resultSignature": "None",
        "durationMs": 0,
        "callerIpAddress": "198.51.100.24",
        "correlationId": "5d2f6a1c-8e3b-4c7d-9a10-2b3c4d5e6f70",
        "identity": "Alice Example",
        "Level": 4,
        "location": "US",
        "properties": {
            "id": "8a7b6c5d-4e3f-4a2b-9c1d-0e9f8a7b6c00",
            "createdDateTime": "2026-12-20T12:20:14.3312917+00:00",
            "userDisplayName": "Alice Example",
            "userPrincipalName": "alice@example.com",
            "userId": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
            "appId": "c44b4083-3bb0-49c1-b47d-974e53cbdf3c",
            "appDisplayName": "Azure Portal",
            "ipAddress": "198.51.100.24",
            "status": {"errorCode": 0},
            "clientAppUsed": "Browser",
            "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            "deviceDetail": {"deviceId": "", "operatingSystem": "Windows10",
                             "browser": "Chrome 131.0.0"},
            "location": {"city": "Seattle", "state": "Washington", "countryOrRegion": "US"},
            "conditionalAccessStatus": "success",
            "isInteractive": True,
            "authenticationRequirement": "multiFactorAuthentication",
            "riskLevelAggregated": "none",
            "riskState": "none",
            "resourceDisplayName": "Windows Azure Service Management API",
            "resourceId": "797f4846-ba00-4fd7-ba43-dac1f8f63013",
        },
    },
    {
        "time": "2026-12-20T12:21:40.9087114Z",
        "resourceId": "/tenants/11111111-2222-3333-4444-555555555555/providers/Microsoft.aadiam",
        "operationName": "Sign-in activity",
        "operationVersion": "1.0",
        "category": "SignInLogs",
        "tenantId": "11111111-2222-3333-4444-555555555555",
        "resultType": "50126",
        "resultSignature": "None",
        "resultDescription": "Error validating credentials due to invalid username or "
                             "password.",
        "durationMs": 0,
        "callerIpAddress": "203.0.113.80",
        "correlationId": "6e3a7b2d-9f4c-4d8e-8b21-3c4d5e6f7a81",
        "identity": "Alice Example",
        "Level": 4,
        "location": "NL",
        "properties": {
            "id": "9b8c7d6e-5f4a-4b3c-8d2e-1f0a9b8c7d11",
            "createdDateTime": "2026-12-20T12:21:40.9087114+00:00",
            "userDisplayName": "Alice Example",
            "userPrincipalName": "alice@example.com",
            "userId": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
            "appId": "00000002-0000-0ff1-ce00-000000000000",
            "appDisplayName": "Office 365 Exchange Online",
            "ipAddress": "203.0.113.80",
            "status": {"errorCode": 50126,
                       "failureReason": "Error validating credentials due to invalid "
                                        "username or password."},
            "clientAppUsed": "IMAP4",
            "userAgent": "BAV2ROPC",
            "deviceDetail": {"deviceId": "", "operatingSystem": "", "browser": ""},
            "location": {"city": "Amsterdam", "state": "Noord-Holland",
                         "countryOrRegion": "NL"},
            "conditionalAccessStatus": "notApplied",
            "isInteractive": True,
            "authenticationRequirement": "singleFactorAuthentication",
            "riskLevelAggregated": "medium",
            "riskState": "atRisk",
            "resourceDisplayName": "Office 365 Exchange Online",
            "resourceId": "00000002-0000-0ff1-ce00-000000000000",
        },
    },
    {
        "time": "2026-12-20T12:23:05.1120045Z",
        "resourceId": "/tenants/11111111-2222-3333-4444-555555555555/providers/Microsoft.aadiam",
        "operationName": "Sign-in activity",
        "operationVersion": "1.0",
        "category": "ServicePrincipalSignInLogs",
        "tenantId": "11111111-2222-3333-4444-555555555555",
        "resultType": "7000215",
        "resultSignature": "None",
        "resultDescription": "Invalid client secret provided.",
        "durationMs": 0,
        "callerIpAddress": "203.0.113.80",
        "correlationId": "7f4b8c3e-a05d-4e9f-9c32-4d5e6f7a8b92",
        "Level": 4,
        "location": "NL",
        "properties": {
            "id": "ac9d8e7f-6a5b-4c4d-9e3f-2a1b0c9d8e22",
            "createdDateTime": "2026-12-20T12:23:05.1120045+00:00",
            "servicePrincipalName": "ci-deployer",
            "servicePrincipalId": "bbbbbbbb-cccc-4ddd-8eee-ffffffffffff",
            "appId": "dddddddd-eeee-4fff-8000-111111111111",
            "ipAddress": "203.0.113.80",
            "status": {"errorCode": 7000215},
            "location": {"countryOrRegion": "NL"},
            "resourceDisplayName": "Azure Key Vault",
            "resourceId": "cfa8b339-82a2-471a-a3c9-0fc0be7a4093",
        },
    },
)

SOURCE = register(SourceType(
    id="azure:signin",
    title="Microsoft Entra ID sign-in logs (storage export)",
    category="identity",
    connection=("s3", "push"),
    default_format="jsonl",
    key_regex=r"insights-logs-(noninteractiveuser|serviceprincipal|managedidentity)?"
              r"signinlogs/.*\.json(\.gz)?$",
    timestamp_paths=("time", "properties.createdDateTime"),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
    # An Event Hubs batch holds its records under `records`.
    unwrap=("records",),
))
