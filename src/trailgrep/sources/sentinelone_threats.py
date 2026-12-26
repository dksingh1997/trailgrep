"""SentinelOne threats (`sentinelone:threats`)."""

from __future__ import annotations

from typing import Any, Dict, Tuple

from . import SourceType, register
from ._common import as_dict, ecs, first, ip, safe, text


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one threat to the `ecs` object.

    A threat is a detection, not an attempt that succeeds or fails, so no outcome is
    set. The mitigation state stays searchable in `threatInfo.mitigationStatus`.
    """
    info = as_dict(event.get("threatInfo"))
    detected = as_dict(event.get("agentDetectionInfo"))
    realtime = as_dict(event.get("agentRealtimeInfo"))
    resource = first(info.get("filePath"), info.get("threatName"))
    host = text(realtime.get("agentComputerName"))
    return ecs({
        "event.action": first(info.get("classification"), "threat"),
        "event.provider": "sentinelone",
        "user.name": first(info.get("processUser"), detected.get("agentLastLoggedInUserName")),
        # The endpoint's own addresses: public first, then private.
        "source.ip": ip(detected.get("externalIp")) or ip(detected.get("agentIpV4")),
        "resource.name": resource or host,
        "resource.type": "file" if resource else ("agent" if host else None),
    })


SETUP = """\
1. In the SentinelOne console create a **service user** under **Settings > Users >
   Service Users** with the Viewer role, scoped to the account or sites you want.
2. Generate an API token for that service user and copy it. Tokens expire, so note the
   date.
3. Note your console host name, for example `example.sentinelone.net`.
4. In Trailgrep add a pull source of type `sentinelone:threats` and enter the host name
   and the token.
5. Trailgrep collects each threat once, when it is created. Later changes to a threat
   (mitigation, analyst verdict) arrive through the `sentinelone:activities` source.
"""

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "id": "1900000000000000001",
        "agentDetectionInfo": {
            "accountId": "1700000000000000001",
            "accountName": "Example Corp",
            "agentDomain": "EXAMPLE",
            "agentIpV4": "10.0.4.17",
            "agentLastLoggedInUserName": "alice",
            "agentOsName": "Windows 11 Pro",
            "agentVersion": "24.1.4.257",
            "externalIp": "198.51.100.24",
            "groupName": "Laptops",
            "siteId": "1710000000000000001",
            "siteName": "Dublin office",
        },
        "agentRealtimeInfo": {
            "accountId": "1700000000000000001",
            "agentComputerName": "LAPTOP-EXAMPLE01",
            "agentId": "1730000000000000001",
            "agentIsActive": True,
            "agentMachineType": "laptop",
            "agentNetworkStatus": "connected",
            "agentOsType": "windows",
            "siteName": "Dublin office",
        },
        "threatInfo": {
            "threatId": "1900000000000000001",
            "threatName": "invoice_2026_12.pdf.exe",
            "classification": "Malware",
            "classificationSource": "Static",
            "confidenceLevel": "malicious",
            "analystVerdict": "undefined",
            "incidentStatus": "unresolved",
            "mitigationStatus": "mitigated",
            "mitigationStatusDescription": "Mitigated",
            "detectionType": "static",
            "engines": ["On-Write Static AI"],
            "filePath": "\\Device\\HarddiskVolume3\\Users\\alice\\Downloads\\"
                        "invoice_2026_12.pdf.exe",
            "fileSize": 482816,
            "sha1": "da39a3ee5e6b4b0d3255bfef95601890afd80709",
            "sha256": None,
            "processUser": "EXAMPLE\\alice",
            "originatorProcess": "chrome.exe",
            "initiatedBy": "agent_policy",
            "createdAt": "2026-12-20T10:50:00.412000Z",
            "identifiedAt": "2026-12-20T10:49:58.900000Z",
            "updatedAt": "2026-12-20T10:50:03.118000Z",
            "storyline": "0A1B2C3D4E5F6071",
        },
        "indicators": [
            {"category": "General", "description": "This binary has a double extension.",
             "ids": [103], "tactics": []}
        ],
        "mitigationStatus": [
            {"action": "kill", "status": "success", "actionsCounters": {"success": 1, "failed": 0}},
            {"action": "quarantine", "status": "success",
             "actionsCounters": {"success": 1, "failed": 0}},
        ],
    },
    {
        "id": "1900000000000000002",
        "agentDetectionInfo": {
            "accountId": "1700000000000000001",
            "accountName": "Example Corp",
            "agentIpV4": "10.0.8.40",
            "agentLastLoggedInUserName": "svc-build",
            "agentOsName": "Ubuntu 24.04",
            "agentVersion": "24.2.1.5",
            "externalIp": "192.0.2.61",
            "groupName": "Build servers",
            "siteName": "Cloud",
        },
        "agentRealtimeInfo": {
            "agentComputerName": "build-runner-07",
            "agentId": "1730000000000000002",
            "agentIsActive": True,
            "agentMachineType": "server",
            "agentNetworkStatus": "connected",
            "agentOsType": "linux",
        },
        "threatInfo": {
            "threatId": "1900000000000000002",
            "threatName": "xmrig",
            "classification": "Cryptominer",
            "classificationSource": "Engine",
            "confidenceLevel": "suspicious",
            "analystVerdict": "undefined",
            "incidentStatus": "unresolved",
            "mitigationStatus": "not_mitigated",
            "mitigationStatusDescription": "Not mitigated",
            "detectionType": "dynamic",
            "engines": ["Behavioral AI"],
            "filePath": "/tmp/.cache/xmrig",
            "fileSize": 6291456,
            "sha1": "356a192b7913b04c54574d18c28d46e6395428ab",
            "processUser": "svc-build",
            "originatorProcess": "bash",
            "initiatedBy": "agent_policy",
            "createdAt": "2026-12-20T10:51:00.007000Z",
            "identifiedAt": "2026-12-20T10:50:59.310000Z",
            "updatedAt": "2026-12-20T10:51:00.007000Z",
        },
        "indicators": [
            {"category": "Evasion", "description": "Process wrote to a hidden directory.",
             "ids": [427], "tactics": [{"name": "Defense Evasion", "source": "MITRE"}]}
        ],
        "mitigationStatus": [],
    },
)

SOURCE = register(SourceType(
    id="sentinelone:threats",
    title="SentinelOne threats",
    category="endpoint",
    connection=("pull",),
    default_format="jsonl",
    timestamp_paths=("threatInfo.createdAt", "threatInfo.identifiedAt"),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
