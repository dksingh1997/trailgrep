"""Sophos Central alerts from the SIEM Integration API (`sophos:alerts`).

Documentation:
https://developer.sophos.com/siem-api-schemas
https://developer.sophos.com/reference/siem-v1/alerts/get-alerts
"""

from __future__ import annotations

from typing import Any, Dict, Tuple

from . import SourceType, register
from ._common import FAILURE, SUCCESS, UNKNOWN, as_dict, ecs, email, ip, safe, text
from .sophos_events import actor

# `data.threat_status` of an alert about a threat, by whether the clean-up worked.
_STATUS = {
    "CLEANED_UP": SUCCESS,
    "NOT_CLEANUPABLE": FAILURE,
    "CLEANUPABLE_NOT_SUPPORTED": FAILURE,
    "CLEANUP_TIMED_OUT": FAILURE,
    "CLEANUP_FAILED": FAILURE,
}


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one Sophos Central alert to the `ecs` object."""
    data = as_dict(event.get("data"))
    status = text(data.get("threat_status"))
    outcome = _STATUS.get(status.upper(), UNKNOWN) if status else UNKNOWN
    user = actor(event.get("source"))
    location = text(event.get("location"))
    return ecs({
        "event.action": text(event.get("type")),
        "event.outcome": outcome,
        "event.provider": "sophos",
        "user.name": user,
        "user.id": text(data.get("user_match_uuid")),
        "user.email": email(user),
        "source.ip": ip(as_dict(data.get("source_info")).get("ip")),
        "resource.name": location,
        "resource.type": text(data.get("endpoint_type")) if location else None,
        "error.code": status if outcome == FAILURE else None,
        "error.message": text(event.get("description")) if outcome == FAILURE else None,
    })


SETUP = """\
1. Sign in to Sophos Central as a super admin of the tenant whose alerts you want. Go
   to **Global Settings > API Credentials Management** and add a credential.
2. Give it the role **Service Principal ReadOnly**. That role can read events and
   alerts and cannot acknowledge alerts or change settings.
3. Copy the client ID and the client secret. The secret is shown once. The same
   credential can serve the `sophos:events` source.
4. In Trailgrep add a pull source of type `sophos:alerts` with the client ID and the
   client secret. Trailgrep finds the tenant ID and the data region by itself.
5. Credentials created in Sophos Central Partner or Sophos Central Enterprise are not
   accepted. Create the credential inside the tenant.
6. Sophos keeps only the last 24 hours in this API. If Trailgrep is stopped for more than
   24 hours, the alerts raised in between are not recoverable from Sophos.
"""

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "id": "9b1f0c2d-1111-4a5b-8c6d-000000000001",
        "customer_id": "57ca9a6b-885f-4e36-95ec-000000000000",
        "type": "Event::Endpoint::Threat::CleanupFailed",
        "severity": "high",
        "source": "FINANCE-LAPTOP-07\\alice",
        "location": "FINANCE-LAPTOP-07",
        "threat": "Troj/Agent-EXMPL",
        "threat_cleanable": True,
        "description": "Manual cleanup required: 'Troj/Agent-EXMPL' at "
                       "'C:\\Users\\alice\\AppData\\Roaming\\svc.exe'",
        "event_service_event_id": "9b1f0c2d-1111-4a5b-8c6d-0000000000e1",
        "data": {
            "endpoint_id": "4f725e46-a174-45a7-a352-000000000001",
            "endpoint_java_id": "f427e564-471a-544a-7a53-000000000001",
            "endpoint_type": "computer",
            "endpoint_platform": "windows",
            "threat_id": "5c8f6e0000000000000000a1",
            "threat_status": "CLEANUP_FAILED",
            "source_info": {"ip": "10.1.39.32"},
            "user_match_uuid": "0e6b2f6c-2222-4d3e-9f4a-000000000001",
        },
        "info": {},
        "when": "2026-12-20T09:20:00.000Z",
        "created_at": "2026-12-20T09:20:02.411Z",
    },
    {
        "id": "9b1f0c2d-1111-4a5b-8c6d-000000000002",
        "customer_id": "57ca9a6b-885f-4e36-95ec-000000000000",
        "type": "Event::Endpoint::NotProtected",
        "severity": "medium",
        "source": "n/a",
        "location": "build-server-02",
        "description": "Real time protection disabled",
        "event_service_event_id": "9b1f0c2d-1111-4a5b-8c6d-0000000000e2",
        "data": {
            "endpoint_id": "4f725e46-a174-45a7-a352-000000000002",
            "endpoint_java_id": "f427e564-471a-544a-7a53-000000000002",
            "endpoint_type": "server",
            "endpoint_platform": "posix",
            "policy_type": 2,
            "source_info": {"ip": "192.168.7.30"},
        },
        "info": {},
        "when": "2026-12-20T10:44:31.000Z",
        "created_at": "2026-12-20T10:44:33.090Z",
    },
    {
        "id": "9b1f0c2d-1111-4a5b-8c6d-000000000003",
        "customer_id": "57ca9a6b-885f-4e36-95ec-000000000000",
        "type": "Event::Endpoint::Threat::Detected",
        "severity": "low",
        "source": "Bob Example",
        "location": "SALES-PC-11",
        "threat": "EICAR-AV-Test",
        "threat_cleanable": True,
        "description": "Malware cleaned up: 'EICAR-AV-Test'",
        "event_service_event_id": "9b1f0c2d-1111-4a5b-8c6d-0000000000e3",
        "data": {
            "endpoint_id": "4f725e46-a174-45a7-a352-000000000003",
            "endpoint_java_id": "f427e564-471a-544a-7a53-000000000003",
            "endpoint_type": "computer",
            "endpoint_platform": "windows",
            "threat_id": "5c8f6e0000000000000000a3",
            "threat_status": "CLEANED_UP",
            "source_info": {"ip": "10.1.40.11"},
        },
        "info": {},
        "when": "2026-12-20T11:05:19.000Z",
        "created_at": "2026-12-20T11:05:20.660Z",
    },
)

SOURCE = register(SourceType(
    id="sophos:alerts",
    title="Sophos Central alerts",
    category="endpoint",
    connection=("pull",),
    default_format="jsonl",
    timestamp_paths=("when", "created_at"),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
