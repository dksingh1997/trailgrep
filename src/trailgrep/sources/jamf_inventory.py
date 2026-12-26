"""Jamf Pro computer inventory reports (`jamf:inventory`).

Documentation: https://developer.jamf.com/jamf-pro/reference/get_v4-computers-inventory
"""

from __future__ import annotations

from typing import Any, Dict, Tuple

from . import SourceType, register
from ._common import UNKNOWN, as_dict, ecs, email, first, ip, safe


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one computer inventory record to the `ecs` object."""
    general = as_dict(event.get("general"))
    owner = as_dict(event.get("userAndLocation"))
    name = first(general.get("name"), as_dict(event.get("hardware")).get("serialNumber"),
                 event.get("udid"), event.get("id"))
    return ecs({
        "event.action": "inventory_report",
        # A report is a snapshot of the computer; it has no result of its own.
        "event.outcome": UNKNOWN,
        "event.provider": "jamf",
        "user.name": first(owner.get("username"), general.get("lastLoggedInUsernameBinary"),
                           general.get("lastLoggedInUsernameSelfService"),
                           general.get("lastLoggedInUsernameMdm")),
        "user.email": email(owner.get("email")),
        "source.ip": ip(general.get("lastIpAddress")) or ip(general.get("lastReportedIpV4"))
        or ip(general.get("lastReportedIpV6")),
        "resource.name": name,
        "resource.type": "computer" if name else None,
    })


SETUP = """\
1. Sign in to Jamf Pro as an administrator and go to **Settings > System > API roles
   and clients**.
2. Create an API role that holds exactly one privilege: **Read Computers**. That
   privilege reads inventory records and cannot change or erase a computer.
3. Create an API client, assign it only that role, enable it, and generate a client
   secret. Copy the client ID and the secret; the secret is shown once.
4. In Trailgrep add a pull source of type `jamf:inventory` with the Jamf Pro server name
   (for example `example.jamfcloud.com`, without `https://`), the client ID and the
   client secret.
5. Jamf Pro has no feed of inventory events. Trailgrep reads each computer whose inventory
   report date is newer than its last poll and stores that record as one event, so a
   computer appears once for every report it sends.
6. By default Trailgrep reads the General, Hardware, Operating System, Security and User
   and Location sections. Add section names to collect more, for example
   `LOCAL_USER_ACCOUNTS` or `APPLICATIONS`; larger records make polls slower.
"""

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "id": "101",
        "udid": "55900BDC-347C-58B1-D249-F32244B11D30",
        "general": {
            "name": "alice-mbp",
            "lastIpAddress": "198.51.100.24",
            "lastReportedIpV4": "10.20.4.17",
            "jamfBinaryVersion": "11.35.0-t1750000000",
            "platform": "Mac",
            "assetTag": "304822",
            "remoteManagement": {"managed": True},
            "supervised": True,
            "mdmCapable": {"capable": True, "capableUsers": ["alice"]},
            "reportDate": "2026-12-20T08:15:42.118Z",
            "lastContact": "2026-12-20T08:15:40.000Z",
            "lastEnrolledDate": "2026-03-02T14:11:09.000Z",
            "enrolledViaAutomatedDeviceEnrollment": True,
            "userApprovedMdm": True,
            "managementId": "73226fb6-61df-4c10-9552-000000000101",
            "lastLoggedInUsernameBinary": "alice",
        },
        "userAndLocation": {"username": "alice", "realname": "Alice Example",
                            "email": "alice@example.com", "position": "Engineer"},
        "hardware": {"make": "Apple", "model": "MacBook Pro (14-inch, 2024)",
                     "modelIdentifier": "Mac16,6", "serialNumber": "EXAMPLESER0101",
                     "appleSilicon": True},
        "operatingSystem": {"name": "macOS", "version": "15.2", "build": "24C101",
                            "fileVault2Status": "ALL_ENCRYPTED"},
        "security": {"sipStatus": "ENABLED",
                     "gatekeeperStatus": "APP_STORE_AND_IDENTIFIED_DEVELOPERS",
                     "firewallEnabled": True, "autoLoginDisabled": True,
                     "remoteDesktopEnabled": False, "secureBootLevel": "FULL_SECURITY",
                     "bootstrapTokenEscrowedStatus": "ESCROWED"},
    },
    {
        "id": "102",
        "udid": "66A11CED-458D-69C2-E35A-A43355C22E41",
        "general": {
            "name": "build-mini-02",
            "lastIpAddress": "203.0.113.19",
            "lastReportedIpV4": "192.168.7.30",
            "jamfBinaryVersion": "11.30.1-t1740000000",
            "platform": "Mac",
            "remoteManagement": {"managed": True},
            "supervised": False,
            "mdmCapable": {"capable": False, "capableUsers": []},
            "reportDate": "2026-12-20T09:47:03.000Z",
            "lastContact": "2026-12-20T09:47:01.000Z",
            "lastEnrolledDate": "2025-08-19T10:00:00.000Z",
            "enrolledViaAutomatedDeviceEnrollment": False,
            "userApprovedMdm": False,
            "managementId": "73226fb6-61df-4c10-9552-000000000102",
        },
        "userAndLocation": {"username": None, "realname": None, "email": None},
        "hardware": {"make": "Apple", "model": "Mac mini (2023)", "modelIdentifier": "Mac14,3",
                     "serialNumber": "EXAMPLESER0102", "appleSilicon": True},
        "operatingSystem": {"name": "macOS", "version": "14.6.1", "build": "23G93",
                            "fileVault2Status": "NOT_ENCRYPTED"},
        "security": {"sipStatus": "DISABLED", "gatekeeperStatus": "DISABLED",
                     "firewallEnabled": False, "autoLoginDisabled": False,
                     "remoteDesktopEnabled": True, "secureBootLevel": "NO_SECURITY",
                     "bootstrapTokenEscrowedStatus": "NOT_ESCROWED"},
    },
)

SOURCE = register(SourceType(
    id="jamf:inventory",
    title="Jamf Pro computer inventory",
    category="endpoint",
    connection=("pull",),
    default_format="jsonl",
    timestamp_paths=("general.reportDate",),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
