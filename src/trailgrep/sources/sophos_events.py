"""Sophos Central events from the SIEM Integration API (`sophos:events`).

Documentation:
https://developer.sophos.com/siem-api-schemas
https://developer.sophos.com/reference/siem-v1/events/get-events
"""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from . import SourceType, register
from ._common import FAILURE, SUCCESS, UNKNOWN, as_dict, ecs, email, integer, ip, safe, text

_NO_USER = ("n/a", "na", "none", "unknown")


def type_outcome(kind: Optional[str]) -> str:
    """The outcome a Sophos event type name spells out, for example `...UpdateFailure`."""
    lowered = (kind or "").lower()
    if "fail" in lowered or "notcleaned" in lowered or "blocked" in lowered:
        return FAILURE
    if "success" in lowered or "succeeded" in lowered or "cleanedup" in lowered:
        return SUCCESS
    return UNKNOWN


def actor(value: Any) -> Optional[str]:
    """The `source` of a record as a user name; Sophos writes `n/a` when there is none."""
    name = text(value)
    return None if name is None or name.lower() in _NO_USER else name


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one Sophos Central event to the `ecs` object."""
    kind = text(event.get("type"))
    outcome = type_outcome(kind)
    ips = as_dict(event.get("ips_threat_data"))
    user = actor(event.get("source"))
    location = text(event.get("location"))
    return ecs({
        "event.action": kind,
        "event.outcome": outcome,
        "event.provider": "sophos",
        "user.name": user,
        "user.id": text(event.get("user_id")),
        "user.email": email(user),
        "source.ip": ip(as_dict(event.get("source_info")).get("ip")),
        "destination.ip": ip(ips.get("remoteIp")),
        "destination.port": integer(ips.get("remotePort")),
        "resource.name": location,
        "resource.type": text(event.get("endpoint_type")) if location else None,
        "error.message": text(event.get("name")) if outcome == FAILURE else None,
    })


SETUP = """\
1. Sign in to Sophos Central as a super admin of the tenant whose events you want. Go
   to **Global Settings > API Credentials Management** and add a credential.
2. Give it the role **Service Principal ReadOnly**. That role can read events and
   alerts and cannot change settings. Do not use Service Principal Super Admin.
3. Copy the client ID and the client secret. The secret is shown once.
4. In Trailgrep add a pull source of type `sophos:events` with the client ID and the
   client secret. Trailgrep finds the tenant ID and the data region by itself.
5. Credentials created in Sophos Central Partner or Sophos Central Enterprise are not
   accepted: they cover many tenants and Trailgrep reads one. Create the credential
   inside the tenant.
6. Sophos keeps only the last 24 hours in this API. The first poll reads at most that
   much, and if Trailgrep is stopped for more than 24 hours the events in between are
   not recoverable from Sophos.
7. To skip noisy event types, list them under event types to leave out, separated by
   commas.
"""

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "id": "6d4a3c9e-73f1-4b3a-9b0e-000000000001",
        "customer_id": "57ca9a6b-885f-4e36-95ec-000000000000",
        "severity": "MEDIUM",
        "group": "MALWARE",
        "type": "Event::Endpoint::Threat::Detected",
        "name": "Malware detected: 'EICAR-AV-Test' at 'C:\\Users\\alice\\Downloads\\eicar.com'",
        "location": "FINANCE-LAPTOP-07",
        "source": "FINANCE-LAPTOP-07\\alice",
        "source_info": {"ip": "10.1.39.32"},
        "endpoint_type": "computer",
        "endpoint_id": "4f725e46-a174-45a7-a352-000000000001",
        "user_id": "5d9b4d1b6c2f3a0e9c000001",
        "threat": "EICAR-AV-Test",
        "when": "2026-12-20T09:12:44.000Z",
        "created_at": "2026-12-20T09:12:45.317Z",
    },
    {
        "id": "6d4a3c9e-73f1-4b3a-9b0e-000000000002",
        "customer_id": "57ca9a6b-885f-4e36-95ec-000000000000",
        "severity": "LOW",
        "group": "UPDATING",
        "type": "Event::Endpoint::UpdateFailure",
        "name": "Failed to install sophos-endpoint: download of the update failed",
        "location": "build-server-02",
        "source": "n/a",
        "source_info": {"ip": "192.168.7.30"},
        "endpoint_type": "server",
        "endpoint_id": "4f725e46-a174-45a7-a352-000000000002",
        "when": "2026-12-20T10:01:10.000Z",
        "created_at": "2026-12-20T10:01:12.004Z",
    },
    {
        "id": "6d4a3c9e-73f1-4b3a-9b0e-000000000003",
        "customer_id": "57ca9a6b-885f-4e36-95ec-000000000000",
        "severity": "HIGH",
        "group": "RUNTIME_DETECTIONS",
        "type": "Event::Endpoint::Threat::IpsOutboundDetection",
        "name": "Outbound network attack detected and stopped",
        "location": "SALES-PC-11",
        "source": "Bob Example",
        "source_info": {"ip": "10.1.40.11"},
        "endpoint_type": "computer",
        "endpoint_id": "4f725e46-a174-45a7-a352-000000000003",
        "user_id": "5d9b4d1b6c2f3a0e9c000003",
        "ips_threat_data": {
            "techSupportId": "2001234",
            "executablePath": "C:\\Users\\bob\\AppData\\Local\\Temp\\updater.exe",
            "executableName": "updater.exe",
            "executablePid": "5120",
            "remoteIp": "203.0.113.80",
            "remotePort": "8443",
            "localPort": "50212",
            "detectionType": 1,
        },
        "when": "2026-12-20T11:30:02.000Z",
        "created_at": "2026-12-20T11:30:03.870Z",
    },
)

SOURCE = register(SourceType(
    id="sophos:events",
    title="Sophos Central events",
    category="endpoint",
    connection=("pull",),
    default_format="jsonl",
    timestamp_paths=("when", "created_at"),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
