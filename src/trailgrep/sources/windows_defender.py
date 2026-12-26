"""Microsoft Defender Antivirus events, as JSON from a forwarder (`windows:defender`).

Detections, the actions taken on them, scans, updates and configuration changes from
the channel `Microsoft-Windows-Windows Defender/Operational`. `_windows` describes the
forwarder layouts that are read.

`ecs.event.action` is the symbolic name Microsoft documents for the event id.
Event reference: https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus
"""

from __future__ import annotations

from typing import Any, Dict, Tuple

from . import SourceType, register
from . import _windows
from ._common import FAILURE, SUCCESS, ecs, safe, text

_PREFIX = "MALWAREPROTECTION_"
# Event id -> symbolic name, from the Microsoft page above, without the common prefix.
_NAMES = {
    1000: "SCAN_STARTED", 1001: "SCAN_COMPLETED", 1002: "SCAN_CANCELLED",
    1006: "MALWARE_DETECTED", 1007: "MALWARE_ACTION_TAKEN", 1008: "MALWARE_ACTION_FAILED",
    1009: "QUARANTINE_RESTORE", 1010: "QUARANTINE_RESTORE_FAILED",
    1011: "QUARANTINE_DELETE", 1012: "QUARANTINE_DELETE_FAILED",
    1013: "MALWARE_HISTORY_DELETE", 1014: "MALWARE_HISTORY_DELETE_FAILED",
    1015: "BEHAVIOR_DETECTED", 1116: "STATE_MALWARE_DETECTED",
    1117: "STATE_MALWARE_ACTION_TAKEN", 1118: "STATE_MALWARE_ACTION_FAILED",
    1119: "STATE_MALWARE_ACTION_CRITICALLY_FAILED", 1120: "THREAT_HASH",
    1127: "FOLDER_GUARD_SECTOR_BLOCK", 1150: "SERVICE_HEALTHY", 1151: "SERVICE_HEALTH_REPORT",
    2000: "SIGNATURE_UPDATED", 2001: "SIGNATURE_UPDATE_FAILED", 2002: "ENGINE_UPDATED",
    2003: "ENGINE_UPDATE_FAILED", 2004: "SIGNATURE_REVERSION",
    2005: "ENGINE_UPDATE_PLATFORMOUTOFDATE", 2006: "PLATFORM_UPDATE_FAILED",
    2007: "PLATFORM_ALMOSTOUTOFDATE", 2010: "SIGNATURE_FASTPATH_UPDATED",
    2011: "SIGNATURE_FASTPATH_DELETED", 2012: "SIGNATURE_FASTPATH_UPDATE_FAILED",
    2013: "SIGNATURE_FASTPATH_DELETED_ALL", 2020: "CLOUD_CLEAN_RESTORE_FILE_DOWNLOADED",
    2021: "CLOUD_CLEAN_RESTORE_FILE_DOWNLOAD_FAILED", 2030: "OFFLINE_SCAN_INSTALLED",
    2031: "OFFLINE_SCAN_INSTALL_FAILED", 2040: "OS_EXPIRING", 2041: "OS_EOL",
    2042: "PROTECTION_EOL", 2050: "SAMPLESUBMISSION_UPLOADED", 3002: "RTP_FEATURE_FAILURE",
    3007: "RTP_FEATURE_RECOVERED", 5000: "RTP_ENABLED", 5001: "RTP_DISABLED",
    5004: "RTP_FEATURE_CONFIGURED", 5007: "CONFIG_CHANGED", 5008: "ENGINE_FAILURE",
    5009: "ANTISPYWARE_ENABLED", 5010: "ANTISPYWARE_DISABLED", 5011: "ANTIVIRUS_ENABLED",
    5012: "ANTIVIRUS_DISABLED", 5100: "EXPIRATION_WARNING_STATE",
    5101: "DISABLED_EXPIRED_STATE",
}
ACTIONS = {number: _PREFIX + name for number, name in _NAMES.items()}


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one Defender Antivirus event to the `ecs` object."""
    number = _windows.event_id(event)
    if number is None:
        return {}
    data = _windows.event_data(event)
    action = ACTIONS.get(number, text(number))
    outcome = None
    if action.endswith(("_FAILED", "_FAILURE")):
        outcome = FAILURE
    elif action.endswith("_ACTION_TAKEN"):
        outcome = SUCCESS
    path = _windows.value(data, "Path")
    host = _windows.computer(event)
    code = _windows.value(data, "Error Code")
    return ecs({
        "event.action": action,
        "event.outcome": outcome,
        "event.provider": _windows.provider(event) or "Microsoft-Windows-Windows Defender",
        "user.name": _windows.short_user(_windows.value(data, "Detection User", "User")),
        "resource.name": path or host,
        "resource.type": "file" if path else ("host" if host else None),
        "error.code": code if outcome == FAILURE else None,
        "error.message": _windows.value(data, "Error Description")
        if outcome == FAILURE else None,
    })


SETUP = _windows.SETUP_FORWARDER % {
    "channel": "Microsoft-Windows-Windows Defender/Operational",
    "source": "windows:defender"} + """\
7. The event data names of this channel contain spaces (`Threat Name`,
   `Detection User`). Quote such a field with backticks in a query, for example
   `` `winlog.event_data.Threat Name`:EICAR ``.
"""

# The Microsoft page above describes the events in prose and prints no JSON, so these
# samples are written from its descriptions of events 1116, 1118 and 5001, in the
# Winlogbeat and NXLog layouts. The detected file is the EICAR test file.
SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "@timestamp": "2026-12-20T12:10:04.611Z",
        "host": {"name": "ws-0142.example.com"},
        "winlog": {
            "channel": "Microsoft-Windows-Windows Defender/Operational",
            "computer_name": "ws-0142.example.com",
            "event_id": "1116",
            "provider_name": "Microsoft-Windows-Windows Defender",
            "record_id": 4182,
            "event_data": {
                "Product Name": "Microsoft Defender Antivirus",
                "Detection ID": "{4E1C3B0A-6C1D-4E0B-9F3A-2B7D5A1C9E10}",
                "Detection Time": "2026-12-20T12:10:04.402Z",
                "Threat ID": "2147519003",
                "Threat Name": "Virus:DOS/EICAR_Test_File",
                "Severity Name": "Severe",
                "Category Name": "Virus",
                "Source Name": "Real-Time Protection",
                "Process Name": "C:\\Windows\\explorer.exe",
                "Detection User": "EXAMPLE\\bob",
                "Path": "file:_C:\\Users\\bob\\Downloads\\eicar.com",
                "Origin Name": "Local machine",
                "Type Name": "Concrete",
                "Action Name": "Not Applicable",
            },
        },
    },
    {
        "@timestamp": "2026-12-20T12:10:09.130Z",
        "host": {"name": "ws-0142.example.com"},
        "winlog": {
            "channel": "Microsoft-Windows-Windows Defender/Operational",
            "computer_name": "ws-0142.example.com",
            "event_id": "1118",
            "provider_name": "Microsoft-Windows-Windows Defender",
            "record_id": 4183,
            "event_data": {
                "Product Name": "Microsoft Defender Antivirus",
                "Detection ID": "{4E1C3B0A-6C1D-4E0B-9F3A-2B7D5A1C9E10}",
                "Threat ID": "2147519003",
                "Threat Name": "Virus:DOS/EICAR_Test_File",
                "Severity Name": "Severe",
                "Category Name": "Virus",
                "Detection User": "EXAMPLE\\bob",
                "Path": "file:_C:\\Users\\bob\\Downloads\\eicar.com",
                "Action Name": "Quarantine",
                "Error Code": "0x80508023",
                "Error Description": "The program could not find the malware and other "
                                     "potentially unwanted software on this device.",
            },
        },
    },
    {
        "EventTime": "2026-12-20T12:12:40.000000+00:00",
        "Hostname": "ws-0142.example.com",
        "EventID": 5001,
        "SourceName": "Microsoft-Windows-Windows Defender",
        "Channel": "Microsoft-Windows-Windows Defender/Operational",
        "Severity": "INFO",
        "RecordNumber": 4184,
        "Product Name": "Microsoft Defender Antivirus",
        "Message": "Microsoft Defender Antivirus Real-time Protection scanning for malware "
                   "and other potentially unwanted software was disabled.",
    },
)

SOURCE = register(SourceType(
    id="windows:defender",
    title="Microsoft Defender Antivirus events",
    category="endpoint",
    connection=("s3", "push"),
    default_format="jsonl",
    timestamp_paths=_windows.TIMESTAMP_PATHS,
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
