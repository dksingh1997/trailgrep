"""Azure Activity Log, the subscription control-plane log (`azure:activity`).

Handles the record shape that diagnostic settings write to Event Hubs and Storage, and
tolerates the slightly different shape of the Activity Log REST API (`caller`,
`operationName.value`, `status.value`).
"""

from __future__ import annotations

import re
from typing import Any, Dict, Optional, Tuple

from . import SourceType, register
from ._common import FAILURE, SUCCESS, UNKNOWN, as_dict, dig, ecs, email, first, ip, safe, text

_UPN = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn"
_NAME = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name"
_OBJECT_ID = "http://schemas.microsoft.com/identity/claims/objectidentifier"
_SUBSCRIPTION = re.compile(r"/subscriptions/([^/]+)", re.IGNORECASE)
_RESOURCE_TYPE = re.compile(r"/providers/([^/]+/[^/]+)", re.IGNORECASE)
_OUTCOMES = {
    "success": SUCCESS, "succeeded": SUCCESS,
    "failure": FAILURE, "failed": FAILURE,
    # Start and Accept mark a request that is still running.
    "start": UNKNOWN, "started": UNKNOWN, "accept": UNKNOWN, "accepted": UNKNOWN,
}


def _value(field: Any) -> Optional[str]:
    """A plain string, or the `value` of the `{value, localizedValue}` pairs the REST API uses."""
    if isinstance(field, dict):
        return text(field.get("value"))
    return text(field)


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one Activity Log record to the `ecs` object."""
    claims = as_dict(dig(event, "identity", "claims")) or as_dict(event.get("claims"))
    operation = _value(event.get("operationName"))
    result = first(_value(event.get("resultType")), _value(event.get("status")))
    outcome = _OUTCOMES.get(result.lower(), UNKNOWN) if result else UNKNOWN
    resource_id = text(event.get("resourceId"))
    caller = text(event.get("caller"))
    name = first(claims.get(_UPN), claims.get(_NAME), claims.get("name"), caller,
                 claims.get("appid"))

    subscription = text(event.get("subscriptionId"))
    resource_type = None
    if resource_id:
        match = _SUBSCRIPTION.search(resource_id)
        subscription = subscription or (match.group(1) if match else None)
        # The last `/providers/<namespace>/<type>` pair names the resource type.
        types = _RESOURCE_TYPE.findall(resource_id)
        resource_type = types[-1] if types else None

    provider = _value(event.get("resourceProviderName"))
    if provider is None and operation and "/" in operation:
        provider = operation.split("/", 1)[0]

    return ecs({
        "event.action": operation,
        "event.outcome": outcome,
        "event.provider": provider,
        "user.name": name,
        "user.id": first(claims.get(_OBJECT_ID),
                         dig(event, "identity", "authorization", "evidence", "principalId")),
        "user.email": email(claims.get(_UPN)) or email(caller),
        "source.ip": (ip(event.get("callerIpAddress")) or ip(claims.get("ipaddr"))
                      or ip(dig(event, "httpRequest", "clientIpAddress"))),
        "cloud.provider": "azure",
        "cloud.account.id": subscription,
        "cloud.region": text(event.get("location")),
        "resource.name": resource_id,
        "resource.type": resource_type,
        "error.code": (first(event.get("resultSignature"), _value(event.get("subStatus")))
                       if outcome == FAILURE else None),
        "error.message": (text(dig(event, "properties", "statusMessage"))
                          if outcome == FAILURE else None),
    })


SETUP = """\
1. In the Azure portal open **Monitor > Activity log > Export Activity Logs** and add a
   diagnostic setting for each subscription. Select at least the Administrative,
   Security and Policy categories.
2. Send the logs to a storage account or an event hub. Trailgrep reads the container
   `insights-activity-logs` of the storage account directly. An event hub needs a
   small forwarder: an Azure Function triggered by the event hub that posts the
   records to a Trailgrep push receiver.
3. Event hubs deliver records wrapped as `{"records": [...]}`; storage blobs hold one
   record per line. Either shape can be sent on: Trailgrep unwraps the `records` array
   itself.
4. In Trailgrep add a connection of type `azure:activity`. For the storage account, choose
   Azure Blob Storage and enter the account, the container and a SAS token that may
   read and list it. For an event hub, choose HTTP push.
5. Expect a delay. Azure itself batches Activity Log delivery, and Trailgrep reads each
   hourly blob once, ten minutes after its hour is over, so events from a storage
   account are searchable 10 to 70 minutes after Azure wrote them.
"""

_SUB = "00000000-1111-2222-3333-444444444444"

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "time": "2026-12-20T10:10:00.1234567Z",
        "resourceId": "/SUBSCRIPTIONS/%s/RESOURCEGROUPS/RG-APP/PROVIDERS/MICROSOFT.NETWORK/"
                      "NETWORKSECURITYGROUPS/NSG-WEB/SECURITYRULES/ALLOW-SSH" % _SUB.upper(),
        "operationName": "MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/SECURITYRULES/WRITE",
        "category": "Administrative",
        "resultType": "Success",
        "resultSignature": "Succeeded.Created",
        "durationMs": "412",
        "callerIpAddress": "198.51.100.24",
        "correlationId": "5a6b7c8d-9e0f-4a1b-8c2d-3e4f5a6b7c8d",
        "identity": {
            "authorization": {
                "scope": "/subscriptions/%s/resourceGroups/rg-app/providers/Microsoft.Network/"
                         "networkSecurityGroups/nsg-web/securityRules/allow-ssh" % _SUB,
                "action": "Microsoft.Network/networkSecurityGroups/securityRules/write",
                "evidence": {
                    "role": "Network Contributor",
                    "roleAssignmentScope": "/subscriptions/%s" % _SUB,
                    "roleAssignmentId": "0a1b2c3d4e5f4a6b8c7d9e0f1a2b3c4d",
                    "roleDefinitionId": "5e6f7a8b9c0d4e1f8a2b3c4d5e6f7a8b",
                    "principalId": "9f8e7d6c5b4a4f3e8d2c1b0a9f8e7d6c",
                    "principalType": "User",
                },
            },
            "claims": {
                "aud": "https://management.core.windows.net/",
                "iss": "https://sts.windows.net/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/",
                "appid": "2b3c4d5e-6f7a-4b8c-9d0e-1f2a3b4c5d6e",
                "http://schemas.microsoft.com/identity/claims/objectidentifier":
                    "9f8e7d6c-5b4a-4f3e-8d2c-1b0a9f8e7d6c",
                "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "alice@example.com",
                "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name": "alice@example.com",
                "name": "Alice Example",
                "ipaddr": "198.51.100.24",
            },
        },
        "level": "Information",
        "location": "global",
        "properties": {
            "statusCode": "Created",
            "serviceRequestId": "7c8d9e0f-1a2b-4c3d-9e4f-5a6b7c8d9e0f",
            "eventCategory": "Administrative",
            "entity": "/subscriptions/%s/resourceGroups/rg-app/providers/Microsoft.Network/"
                      "networkSecurityGroups/nsg-web/securityRules/allow-ssh" % _SUB,
            "message": "Microsoft.Network/networkSecurityGroups/securityRules/write",
        },
        "tenantId": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
    },
    {
        "time": "2026-12-20T10:14:37.9876543Z",
        "resourceId": "/SUBSCRIPTIONS/%s/RESOURCEGROUPS/RG-DATA/PROVIDERS/MICROSOFT.KEYVAULT/"
                      "VAULTS/KV-EXAMPLE-PROD" % _SUB.upper(),
        "operationName": "MICROSOFT.KEYVAULT/VAULTS/DELETE",
        "category": "Administrative",
        "resultType": "Failure",
        "resultSignature": "Failed.Forbidden",
        "durationMs": "97",
        "callerIpAddress": "203.0.113.80:49152",
        "correlationId": "6b7c8d9e-0f1a-4b2c-9d3e-4f5a6b7c8d9e",
        "identity": {
            "authorization": {
                "scope": "/subscriptions/%s/resourceGroups/rg-data/providers/"
                         "Microsoft.KeyVault/vaults/kv-example-prod" % _SUB,
                "action": "Microsoft.KeyVault/vaults/delete",
                "evidence": {"role": "Reader", "principalType": "ServicePrincipal",
                             "principalId": "1a2b3c4d5e6f4a7b8c9d0e1f2a3b4c5d"},
            },
            "claims": {
                "aud": "https://management.azure.com/",
                "iss": "https://sts.windows.net/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/",
                "appid": "3c4d5e6f-7a8b-4c9d-8e0f-1a2b3c4d5e6f",
                "http://schemas.microsoft.com/identity/claims/objectidentifier":
                    "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d",
            },
        },
        "level": "Error",
        "location": "westeurope",
        "properties": {
            "statusCode": "Forbidden",
            "statusMessage": "{\"error\":{\"code\":\"AuthorizationFailed\","
                             "\"message\":\"The client "
                             "does not have authorization to perform action "
                             "'Microsoft.KeyVault/vaults/delete' over the scope.\"}}",
            "eventCategory": "Administrative",
            "entity": "/subscriptions/%s/resourceGroups/rg-data/providers/"
                      "Microsoft.KeyVault/vaults/kv-example-prod" % _SUB,
            "message": "Microsoft.KeyVault/vaults/delete",
        },
        "tenantId": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
    },
)

SOURCE = register(SourceType(
    id="azure:activity",
    title="Azure Activity Log",
    category="cloud",
    connection=("s3", "push"),
    default_format="jsonl",
    # Storage export layout, kept by most forwarders:
    # insights-activity-logs/resourceId=/SUBSCRIPTIONS/<id>/y=.../m=.../d=.../h=.../m=00/PT1H.json
    key_regex=r"insights-activity-logs/.*\.json(\.gz)?$",
    timestamp_paths=("time", "eventTimestamp"),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
    unwrap=("records",),
))
