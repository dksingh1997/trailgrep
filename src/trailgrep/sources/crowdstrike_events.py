"""CrowdStrike Falcon Event Streams: detections and console audit events (`crowdstrike:events`)."""

from __future__ import annotations

from typing import Any, Dict, Tuple

from . import SourceType, register
from ._common import as_dict, dig, ecs, email, first, ip, outcome, safe


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one stream event (`metadata` plus `event`) to the `ecs` object."""
    body = as_dict(event.get("event"))
    user = first(body.get("UserId"), body.get("UserName"))
    host = first(body.get("ComputerName"), body.get("HostnameField"), body.get("Hostname"))
    success = body.get("Success")
    return ecs({
        # Audit events name an operation; detections and incidents only have a type.
        "event.action": first(body.get("OperationName"), dig(event, "metadata", "eventType")),
        "event.outcome": outcome(success) if isinstance(success, bool) else None,
        "event.provider": first(body.get("ServiceName"), "crowdstrike"),
        "user.name": user,
        "user.id": first(body.get("UserUUID"), body.get("UserId")),
        "user.email": email(user),
        "source.ip": ip(body.get("UserIp")),
        "resource.name": host,
        "resource.type": "host" if host else None,
    })


SETUP = """\
1. In the Falcon console open **Support and resources > API clients and keys** and
   create an API client with the **Event streams: Read** scope. Copy the client ID and
   the secret; the secret is shown once.
2. Note which Falcon cloud your tenant is on (US-1, US-2, EU-1 or a GovCloud region).
   The API base URL differs for each, for example `https://api.crowdstrike.com` for
   US-1 and `https://api.eu-1.crowdstrike.com` for EU-1.
3. In Trailgrep add a pull source of type `crowdstrike:events`. Enter the base URL, the
   client ID and the secret.
4. Each API client can hold one stream per application ID. If another tool already
   reads the stream, give Trailgrep its own application ID so the two do not disconnect
   each other.
5. Trailgrep remembers the last offset it read on each stream partition and resumes from
   it, so a restart does not lose events.
"""

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "metadata": {
            "customerIDString": "f9e8d7c6b5a4039281706f5e4d3c2b1a",
            "offset": 14947764,
            "eventType": "AuthActivityAuditEvent",
            "eventCreationTime": 1797763200000,
            "version": "1.0",
        },
        "event": {
            "UserId": "alice@example.com",
            "UserIp": "198.51.100.24",
            "OperationName": "twoFactorAuthenticate",
            "ServiceName": "CrowdStrike Authentication",
            "Success": True,
            "UTCTimestamp": 1797763200,
            "AuditKeyValues": [{"Key": "target_name", "ValueString": "alice@example.com"}],
        },
    },
    {
        "metadata": {
            "customerIDString": "f9e8d7c6b5a4039281706f5e4d3c2b1a",
            "offset": 14947765,
            "eventType": "AuthActivityAuditEvent",
            "eventCreationTime": 1797763270000,
            "version": "1.0",
        },
        "event": {
            "UserId": "bob@example.com",
            "UserIp": "203.0.113.80",
            "OperationName": "userAuthenticate",
            "ServiceName": "CrowdStrike Authentication",
            "Success": False,
            "UTCTimestamp": 1797763270,
            "AuditKeyValues": [{"Key": "target_name", "ValueString": "bob@example.com"}],
        },
    },
    {
        "metadata": {
            "customerIDString": "f9e8d7c6b5a4039281706f5e4d3c2b1a",
            "offset": 14947766,
            "eventType": "DetectionSummaryEvent",
            "eventCreationTime": 1797763800000,
            "version": "1.0",
        },
        "event": {
            "ProcessStartTime": 1797763790,
            "ProcessEndTime": 0,
            "ProcessId": 880123456789,
            "ParentProcessId": 880123400000,
            "ComputerName": "LAPTOP-EXAMPLE01",
            "UserName": "alice",
            "DetectName": "Suspicious Activity",
            "DetectDescription": "A PowerShell script launched with an encoded command "
                                 "and attempted to bypass the execution policy.",
            "Severity": 4,
            "SeverityName": "High",
            "FileName": "powershell.exe",
            "FilePath": "\\Device\\HarddiskVolume3\\Windows\\System32\\WindowsPowerShell\\v1.0",
            "CommandLine": "powershell.exe -NoProfile -EncodedCommand SQBFAFgA",
            "SHA256String": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            "MachineDomain": "EXAMPLE",
            "SensorId": "0a1b2c3d4e5f60718293a4b5c6d7e8f9",
            "LocalIP": "10.0.4.17",
            "MACAddress": "00-00-5e-00-53-17",
            "Tactic": "Execution",
            "Technique": "PowerShell",
            "Objective": "Follow Through",
            "PatternDispositionDescription": "Detection, standard detection.",
            "PatternDispositionValue": 0,
            "DetectId": "ldt:0a1b2c3d4e5f60718293a4b5c6d7e8f9:1234567890",
        },
    },
)

SOURCE = register(SourceType(
    id="crowdstrike:events",
    title="CrowdStrike Falcon Event Streams",
    category="endpoint",
    connection=("pull",),
    default_format="jsonl",
    timestamp_paths=("metadata.eventCreationTime", "event.UTCTimestamp"),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
    # What CrowdStrike writes to a bucket is Falcon Data Replicator: other records.
    files_instead="crowdstrike:fdr",
))
