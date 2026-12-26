"""Windows Sysmon events, as JSON from a forwarder (`windows:sysmon`).

Sysmon (System Monitor, part of Sysinternals) records process creation, network
connections, file and registry changes and DNS queries in the channel
`Microsoft-Windows-Sysmon/Operational`. `_windows` describes the forwarder layouts that
are read.

`ecs.event.action` is the name Sysmon itself uses for the event id in its configuration
file (`ProcessCreate`, `NetworkConnect`, `DnsQuery`, ...).
Event reference: https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
"""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from . import SourceType, register
from . import _windows
from ._common import FAILURE, SUCCESS, dns_name, ecs, integer, ip, safe, text

ACTIONS = {
    1: "ProcessCreate",
    2: "FileCreateTime",
    3: "NetworkConnect",
    4: "ServiceStateChange",
    5: "ProcessTerminate",
    6: "DriverLoad",
    7: "ImageLoad",
    8: "CreateRemoteThread",
    9: "RawAccessRead",
    10: "ProcessAccess",
    11: "FileCreate",
    12: "RegistryEvent",
    13: "RegistryEvent",
    14: "RegistryEvent",
    15: "FileCreateStreamHash",
    16: "ServiceConfigurationChange",
    17: "PipeEvent",
    18: "PipeEvent",
    19: "WmiEvent",
    20: "WmiEvent",
    21: "WmiEvent",
    22: "DnsQuery",
    23: "FileDelete",
    24: "ClipboardChange",
    25: "ProcessTampering",
    26: "FileDeleteDetected",
    27: "FileBlockExecutable",
    28: "FileBlockShredding",
    29: "FileExecutableDetected",
    255: "Error",
}
# QueryStatus of a DnsQuery event is a Windows error code.
_DNS_STATUS = {"0": "NOERROR", "9001": "FORMERR", "9002": "SERVFAIL", "9003": "NXDOMAIN",
               "9004": "NOTIMP", "9005": "REFUSED"}
_FILE_EVENTS = frozenset((2, 11, 15, 23, 26, 27, 28, 29))
_REGISTRY_EVENTS = frozenset((12, 13, 14))


def _resource(number: int, data: Dict[str, Any]) -> Tuple[Optional[str], Optional[str]]:
    if number in _FILE_EVENTS:
        name = _windows.value(data, "TargetFilename")
        if name:
            return name, "file"
    if number in _REGISTRY_EVENTS:
        name = _windows.value(data, "TargetObject")
        if name:
            return name, "registry"
    if number == 22:
        name = dns_name(_windows.value(data, "QueryName"))
        if name:
            return name, "domain"
    name = _windows.value(data, "Image", "ImageLoaded", "SourceImage")
    return name, "process" if name else None


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one Sysmon event to the `ecs` object."""
    number = _windows.event_id(event)
    if number is None:
        return {}
    data = _windows.event_data(event)
    resource, resource_type = _resource(number, data)
    fields: Dict[str, Any] = {
        "event.action": ACTIONS.get(number, text(number)),
        "event.outcome": FAILURE if number == 255 else None,
        "event.provider": _windows.provider(event) or "Microsoft-Windows-Sysmon",
        "user.name": _windows.short_user(_windows.value(data, "User")),
        "resource.name": resource,
        "resource.type": resource_type,
    }
    if number == 3:
        protocol = _windows.value(data, "Protocol")
        fields.update({
            "source.ip": ip(_windows.value(data, "SourceIp")),
            "source.port": integer(_windows.value(data, "SourcePort")),
            "destination.ip": ip(_windows.value(data, "DestinationIp")),
            "destination.port": integer(_windows.value(data, "DestinationPort")),
            "network.transport": protocol.lower() if protocol else None,
        })
    elif number == 22:
        status = _windows.value(data, "QueryStatus")
        failed = status is not None and status != "0"
        fields.update({
            "event.outcome": None if status is None else (FAILURE if failed else SUCCESS),
            "dns.question.name": dns_name(_windows.value(data, "QueryName")),
            "dns.response_code": _DNS_STATUS.get(status or ""),
            "error.code": _DNS_STATUS.get(status or "", status) if failed else None,
        })
    return ecs(fields)


SETUP = _windows.SETUP_FORWARDER % {"channel": "Microsoft-Windows-Sysmon/Operational",
                                    "source": "windows:sysmon"} + """\
7. Sysmon records only what its configuration file asks for. Network connections
   (event 3) and DNS queries (event 22) are off until a rule turns them on.
"""

# The first sample is NXLog's JSON example of a process creation event from
# https://docs.nxlog.co/integrate/sysmon.html, with the long `Message` text left out.
# The other two use the Winlogbeat field names and the event data names of Sysmon
# events 3 and 22.
SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "EventTime": "2015-04-27 15:23:46",
        "Hostname": "WIN-OUNNPISDHIG",
        "Keywords": -9223372036854776000,
        "EventType": "INFO",
        "SeverityValue": 2,
        "Severity": "INFO",
        "EventID": 1,
        "SourceName": "Microsoft-Windows-Sysmon",
        "ProviderGuid": "{5770385F-C22A-43E0-BF4C-06F5698FFBD9}",
        "Version": 3,
        "Task": 1,
        "OpcodeValue": 0,
        "RecordNumber": 2335906,
        "ProcessID": 1680,
        "ThreadID": 1728,
        "Channel": "Microsoft-Windows-Sysmon/Operational",
        "Domain": "NT AUTHORITY",
        "AccountName": "SYSTEM",
        "UserID": "SYSTEM",
        "AccountType": "Well Known Group",
        "Opcode": "Info",
        "UtcTime": "2015.04.27. 13:23",
        "ProcessGuid": "{00000000-3862-553E-0000-001051D40527}",
        "Image": "c:\\Program Files (x86)\\nxlog\\nxlog.exe",
        "CommandLine": "\"c:\\Program Files (x86)\\nxlog\\nxlog.exe\" -f",
        "User": "WIN-OUNNPISDHIG\\Administrator",
        "LogonGuid": "{00000000-568E-5453-0000-0020D5ED0400}",
        "LogonId": "0x4edd5",
        "TerminalSessionId": "2",
        "IntegrityLevel": "High",
        "HashType": "SHA1",
        "Hash": "1DCE4B0F24C40473CE7B2C57EB4F7E9E3E14BF94",
        "ParentProcessGuid": "{00000000-3862-553E-0000-001088D30527}",
        "ParentProcessId": "26544",
        "ParentImage": "C:\\msys\\1.0\\bin\\sh.exe",
        "ParentCommandLine": "C:\\msys\\1.0\\bin\\sh.exe",
        "EventReceivedTime": "2015-04-27 15:23:47",
        "SourceModuleName": "in",
        "SourceModuleType": "im_msvistalog",
    },
    {
        "@timestamp": "2026-12-20T12:05:31.204Z",
        "host": {"name": "ws-0142.example.com"},
        "winlog": {
            "channel": "Microsoft-Windows-Sysmon/Operational",
            "computer_name": "ws-0142.example.com",
            "event_id": "3",
            "provider_name": "Microsoft-Windows-Sysmon",
            "record_id": 88213,
            "event_data": {
                "RuleName": "-",
                "UtcTime": "2026-12-20 12:05:30.911",
                "ProcessGuid": "{0a1b2c3d-5e6f-6587-1c02-000000001f00}",
                "ProcessId": "7312",
                "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "User": "EXAMPLE\\bob",
                "Protocol": "tcp",
                "Initiated": "true",
                "SourceIsIpv6": "false",
                "SourceIp": "10.0.4.142",
                "SourceHostname": "ws-0142.example.com",
                "SourcePort": "50412",
                "DestinationIsIpv6": "false",
                "DestinationIp": "203.0.113.80",
                "DestinationHostname": "-",
                "DestinationPort": "8443",
            },
        },
    },
    {
        "@timestamp": "2026-12-20T12:05:29.877Z",
        "host": {"name": "ws-0142.example.com"},
        "winlog": {
            "channel": "Microsoft-Windows-Sysmon/Operational",
            "computer_name": "ws-0142.example.com",
            "event_id": "22",
            "provider_name": "Microsoft-Windows-Sysmon",
            "record_id": 88212,
            "event_data": {
                "RuleName": "-",
                "UtcTime": "2026-12-20 12:05:29.402",
                "ProcessGuid": "{0a1b2c3d-5e6f-6587-1c02-000000001f00}",
                "ProcessId": "7312",
                "QueryName": "x7f3k2q9.tunnel.example.com",
                "QueryStatus": "9003",
                "QueryResults": "-",
                "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "User": "EXAMPLE\\bob",
            },
        },
    },
)

SOURCE = register(SourceType(
    id="windows:sysmon",
    title="Windows Sysmon",
    category="endpoint",
    connection=("s3", "push"),
    default_format="jsonl",
    timestamp_paths=_windows.TIMESTAMP_PATHS,
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
