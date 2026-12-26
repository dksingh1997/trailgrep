"""Microsoft Entra ID directory audit logs (`entra:audit`).

Documentation:
https://learn.microsoft.com/en-us/graph/api/directoryaudit-list
https://learn.microsoft.com/en-us/graph/api/resources/directoryaudit
"""

from __future__ import annotations

from typing import Any, Dict, Tuple

from . import SourceType, register
from ._common import FAILURE, SUCCESS, UNKNOWN, as_dict, dig, ecs, email, first, ip, safe, text

_OUTCOMES = {"success": SUCCESS, "failure": FAILURE, "timeout": FAILURE}


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one directory audit record to the `ecs` object."""
    result = text(event.get("result"))
    outcome = _OUTCOMES.get(result.lower(), UNKNOWN) if result else UNKNOWN
    user = as_dict(dig(event, "initiatedBy", "user"))
    app = as_dict(dig(event, "initiatedBy", "app"))
    principal = text(user.get("userPrincipalName"))
    target = as_dict(dig(event, "targetResources", 0))
    target_user = text(target.get("userPrincipalName"))
    return ecs({
        "event.action": text(event.get("activityDisplayName")),
        "event.outcome": outcome,
        "event.provider": "entra",
        "user.name": first(principal, user.get("displayName"), app.get("displayName")),
        "user.id": first(user.get("id"), app.get("servicePrincipalId"), app.get("appId")),
        "user.email": email(principal),
        "user.target.name": target_user,
        "source.ip": ip(user.get("ipAddress")),
        "resource.name": first(target.get("displayName"), target_user, target.get("id")),
        "resource.type": text(target.get("type")),
        "error.message": text(event.get("resultReason")) if outcome == FAILURE else None,
    })


SETUP = """\
1. In the Microsoft Entra admin center open **Entra ID > App registrations > New
   registration**. Name it, keep it single tenant and register it. Copy the
   **Application (client) ID** and the **Directory (tenant) ID** from its overview.
2. Open **API permissions > Add a permission > Microsoft Graph > Application
   permissions** and add `AuditLog.Read.All`. Remove the default `User.Read`. Then
   choose **Grant admin consent**. This needs a Privileged Role Administrator or a
   Global Administrator. `AuditLog.Read.All` is read-only and is the least privileged
   permission Microsoft lists for directory audit logs; grant nothing else.
3. Open **Certificates & secrets > New client secret**, choose an expiry and copy the
   secret **Value** (not the secret ID). It is shown once. Note the expiry date: the
   source stops when the secret expires.
4. In Trailgrep add a pull source of type `entra:audit` with the tenant ID, the client ID
   and the client secret. The same app registration can serve `entra:signin`.
5. Trailgrep polls every few minutes, re-reads the last 30 minutes each time to catch
   records Microsoft publishes late, and keeps its place between polls. The first
   poll reads the last 24 hours.
"""

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "id": "Directory_504a302a-8f2d-418d-b7df-bf77de6ed831_M1N6X_27777783",
        "category": "UserManagement",
        "correlationId": "504a302a-8f2d-418d-b7df-bf77de6ed831",
        "result": "success",
        "resultReason": "",
        "activityDisplayName": "Update user",
        "activityDateTime": "2026-12-20T10:07:31.5385281Z",
        "loggedByService": "Core Directory",
        "operationType": "Update",
        "initiatedBy": {
            "app": None,
            "user": {"id": "2c940657-1026-4386-bcfd-3176637ba5e7", "displayName": None,
                     "userPrincipalName": "admin@example.com", "ipAddress": "198.51.100.61",
                     "userType": None, "homeTenantId": None, "homeTenantName": None},
        },
        "targetResources": [{
            "id": "2c940657-1026-4386-bcfd-3176637ba5e7", "displayName": None,
            "type": "User", "userPrincipalName": "carol@example.com", "groupType": None,
            "modifiedProperties": [{"displayName": "StrongAuthenticationMethod",
                                    "oldValue": "[]", "newValue": "[{\"MethodType\":6}]"}],
        }],
        "additionalDetails": [{"key": "UserType", "value": "Member"}],
    },
    {
        "id": "Directory_9d0a1b2c-3d4e-4f5a-8b6c-7d8e9f0a1b2c_K8P2Q_31888812",
        "category": "RoleManagement",
        "correlationId": "9d0a1b2c-3d4e-4f5a-8b6c-7d8e9f0a1b2c",
        "result": "failure",
        "resultReason": "Microsoft.Online.Workflows.AuthorizationException",
        "activityDisplayName": "Add member to role",
        "activityDateTime": "2026-12-20T10:31:02.1180042Z",
        "loggedByService": "Core Directory",
        "operationType": "Assign",
        "initiatedBy": {
            "app": {"appId": None, "displayName": "Example Provisioning Service",
                    "servicePrincipalId": "7f6e5d4c-3b2a-4190-8f7e-6d5c4b3a2910",
                    "servicePrincipalName": None},
            "user": None,
        },
        "targetResources": [{
            "id": "0e1f2a3b-4c5d-4e6f-8a7b-9c0d1e2f3a4b", "displayName": None,
            "type": "User", "userPrincipalName": "dave@example.com", "groupType": None,
            "modifiedProperties": [{"displayName": "Role.DisplayName", "oldValue": None,
                                    "newValue": "\"Security Administrator\""}],
        }],
        "additionalDetails": [],
    },
)

SOURCE = register(SourceType(
    id="entra:audit",
    title="Microsoft Entra ID audit logs",
    category="identity",
    connection=("pull",),
    default_format="jsonl",
    timestamp_paths=("activityDateTime",),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
