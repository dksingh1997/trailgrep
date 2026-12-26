"""CrowdStrike Falcon Data Replicator sensor events (`crowdstrike:fdr`)."""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from . import SourceType, register
from ._common import FAILURE, SUCCESS, dns_name, ecs, first, integer, ip, protocol_name, safe, text

# Fields that name the main object of an event, in order of preference.
_RESOURCE_KEYS = (
    ("TargetFileName", "file"),
    ("ImageFileName", "process"),
    ("DomainName", "domain"),
    ("ComputerName", "host"),
    ("aid", "host"),
)


def _outcome(name: Optional[str]) -> Optional[str]:
    """Only logon events have an outcome; process, file and network events do not."""
    if name is None:
        return None
    if "Failed" in name:
        return FAILURE
    return SUCCESS if name.startswith("UserLogon") else None


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one FDR event to the `ecs` object."""
    name = text(event.get("event_simpleName"))
    local = ip(event.get("LocalAddressIP4")) or ip(event.get("LocalAddressIP6"))
    remote = ip(event.get("RemoteAddressIP4")) or ip(event.get("RemoteAddressIP6"))
    # `aip` is the address the sensor connects from, as CrowdStrike's cloud sees it.
    sensor = ip(event.get("aip"))
    logon = name is not None and name.startswith("UserLogon")

    source = destination = None
    if logon:
        source = remote or sensor  # the machine the user logged on from
    elif local and remote:
        source, destination = local, remote  # a connection made by the host
    else:
        source = sensor

    resource_name = resource_type = None
    for key, kind in _RESOURCE_KEYS:
        resource_name = text(event.get(key))
        if resource_name:
            resource_type = kind
            break

    domain = dns_name(event.get("DomainName"))
    return ecs({
        "event.action": name,
        "event.outcome": _outcome(name),
        "event.provider": "crowdstrike",
        "user.name": text(event.get("UserName")),
        "user.id": first(event.get("UserSid"), event.get("UserPrincipal"), event.get("UID")),
        "source.ip": source,
        "source.port": integer(event.get("LocalPort")) if destination else None,
        "destination.ip": destination,
        "destination.port": integer(event.get("RemotePort")) if destination else None,
        "network.transport": protocol_name(event.get("Protocol")) if destination else None,
        "dns.question.name": domain if name and name.startswith("DnsRequest") else None,
        "resource.name": resource_name,
        "resource.type": resource_type,
        "error.code": text(event.get("SubStatus")) if name and "Failed" in name else None,
    })


SETUP = """\
1. Falcon Data Replicator is a paid add-on. Ask CrowdStrike to enable it for your
   customer ID, then create an FDR feed in the Falcon console.
2. FDR writes batches to an S3 bucket that CrowdStrike owns and announces each batch on
   an SQS queue. Run CrowdStrike's replicator (or your own copy job) to copy the batches
   into a bucket in your account, keeping the `data/<batch>/part-*.gz` layout.
3. Allow the role that Trailgrep ingests with to call `s3:ListBucket` and `s3:GetObject`
   on your bucket.
4. In Trailgrep add an S3 source of type `crowdstrike:fdr` with the bucket and prefix.
5. FDR is very high volume. Limit the feed to the event types you need, or start with
   a few days and check the size.
"""

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "event_simpleName": "ProcessRollup2",
        "name": "ProcessRollup2V19",
        "aid": "0a1b2c3d4e5f60718293a4b5c6d7e8f9",
        "cid": "f9e8d7c6b5a4039281706f5e4d3c2b1a",
        "aip": "198.51.100.24",
        "timestamp": "1797762000412",
        "event_platform": "Win",
        "id": "3c4d5e6f-7a8b-11ef-9c0d-0a1b2c3d4e5f",
        "ConfigBuild": "1007.3.0018410.1",
        "TargetProcessId": "880123456789",
        "ParentProcessId": "880123400000",
        "SourceProcessId": "880123400000",
        "ImageFileName": "\\Device\\HarddiskVolume3\\Windows\\System32\\"
                         "WindowsPowerShell\\v1.0\\powershell.exe",
        "CommandLine": "powershell.exe -NoProfile -ExecutionPolicy Bypass "
                       "-File C:\\Temp\\collect.ps1",
        "ParentBaseFileName": "cmd.exe",
        "SHA256HashData": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        "UserName": "alice",
        "UserSid": "S-1-5-21-1111111111-2222222222-3333333333-1105",
        "ProcessStartTime": "1797762000.301",
        "IntegrityLevel": "8192",
    },
    {
        "event_simpleName": "UserLogonFailed2",
        "name": "UserLogonFailed2MacV2",
        "aid": "1b2c3d4e5f60718293a4b5c6d7e8f90a",
        "cid": "f9e8d7c6b5a4039281706f5e4d3c2b1a",
        "aip": "192.0.2.61",
        "timestamp": "1797762065120",
        "event_platform": "Win",
        "id": "4d5e6f7a-8b9c-11ef-8d1e-1b2c3d4e5f60",
        "ConfigBuild": "1007.3.0018410.1",
        "ContextTimeStamp": "1797762065.098",
        "UserName": "administrator",
        "LogonDomain": "EXAMPLE",
        "LogonType": "10",
        "RemoteAddressIP4": "203.0.113.80",
        "ClientComputerName": "WIN-EXAMPLE99",
        "Status": "3221225581",
        "SubStatus": "3221225578",
    },
    {
        "event_simpleName": "NetworkConnectIP4",
        "name": "NetworkConnectIP4V5",
        "aid": "0a1b2c3d4e5f60718293a4b5c6d7e8f9",
        "cid": "f9e8d7c6b5a4039281706f5e4d3c2b1a",
        "aip": "198.51.100.24",
        "timestamp": "1797762070777",
        "event_platform": "Win",
        "id": "5e6f7a8b-9c0d-11ef-9e2f-2c3d4e5f6071",
        "ContextProcessId": "880123456789",
        "ContextTimeStamp": "1797762070.501",
        "LocalAddressIP4": "10.0.4.17",
        "LocalPort": "51822",
        "RemoteAddressIP4": "203.0.113.200",
        "RemotePort": "443",
        "Protocol": "6",
        "ConnectionDirection": "0",
    },
)

SOURCE = register(SourceType(
    id="crowdstrike:fdr",
    title="CrowdStrike Falcon Data Replicator",
    category="endpoint",
    connection=("s3",),
    default_format="jsonl",
    default_compression="gzip",
    # data/<batch id>/part-00000.gz
    key_regex=r"(^|/)data/[0-9a-fA-F-]+/part-\d+\.gz$",
    timestamp_paths=("timestamp", "ContextTimeStamp"),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
