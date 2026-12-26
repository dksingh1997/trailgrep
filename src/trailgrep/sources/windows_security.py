"""Windows Security event log, as JSON from a forwarder (`windows:security`).

Logons, account changes, process creation and audit policy changes from the `Security`
channel. `_windows` describes the forwarder layouts that are read.

`ecs.event.action` is a short name for the best-known event ids (the table below) and
the event id as text for every other event.
Event reference: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625
"""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from . import SourceType, register
from . import _windows
from ._common import FAILURE, SUCCESS, ecs, integer, ip, safe, text

ACTIONS = {
    1102: "audit-log-cleared",
    4624: "logon",
    4625: "logon",
    4634: "logoff",
    4647: "logoff",
    4648: "explicit-credential-logon",
    4672: "special-privileges-assigned",
    4688: "process-created",
    4689: "process-exited",
    4697: "service-installed",
    4698: "scheduled-task-created",
    4719: "audit-policy-changed",
    4720: "user-account-created",
    4722: "user-account-enabled",
    4723: "password-change-attempted",
    4724: "password-reset-attempted",
    4725: "user-account-disabled",
    4726: "user-account-deleted",
    4728: "group-member-added",
    4729: "group-member-removed",
    4732: "group-member-added",
    4733: "group-member-removed",
    4738: "user-account-changed",
    4740: "user-account-locked-out",
    4756: "group-member-added",
    4757: "group-member-removed",
    4767: "user-account-unlocked",
    4768: "kerberos-tgt-requested",
    4769: "kerberos-service-ticket-requested",
    4771: "kerberos-preauthentication-failed",
    4776: "credential-validation",
}
# Events in which the "target" account is the one that acts (it logs on or off).
_ACTOR_IS_TARGET = frozenset((4624, 4625, 4634, 4647, 4768, 4769, 4771, 4776))
_ALWAYS_FAILURE = frozenset((4625, 4771))
_STATUS_DECIDES = frozenset((4768, 4769, 4776))


def _status(data: Dict[str, Any]) -> Optional[str]:
    """The most specific status code that is not zero."""
    for name in ("SubStatus", "Status", "FailureCode", "ErrorCode"):
        code = _windows.value(data, name)
        if code and code.lower() not in ("0x0", "0", "0x00000000"):
            return code
    return None


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one Security event to the `ecs` object."""
    number = _windows.event_id(event)
    if number is None:
        return {}
    data = _windows.event_data(event)
    status = _status(data)
    outcome = _windows.audit_outcome(event)
    if outcome is None:
        if number in _ALWAYS_FAILURE:
            outcome = FAILURE
        elif number in _STATUS_DECIDES:
            outcome = FAILURE if status else SUCCESS
        elif number == 4624:
            outcome = SUCCESS
    subject = _windows.value(data, "SubjectUserName")
    target = _windows.value(data, "TargetUserName")
    if number in _ACTOR_IS_TARGET:
        user, user_id, other = target, _windows.value(data, "TargetUserSid", "TargetSid"), None
    else:
        user, user_id, other = subject, _windows.value(data, "SubjectUserSid"), target
    process = _windows.value(data, "NewProcessName") if number == 4688 else None
    host = _windows.computer(event)
    address = _windows.value(data, "IpAddress", "ClientAddress")
    if address and address.lower().startswith("::ffff:"):
        address = address[7:]
    return ecs({
        "event.action": ACTIONS.get(number, text(number)),
        "event.outcome": outcome,
        "event.provider": _windows.provider(event) or "Microsoft-Windows-Security-Auditing",
        "user.name": user,
        "user.id": None if user_id in ("S-1-0-0", None) else user_id,
        "user.target.name": other if other != user else None,
        "source.ip": ip(address),
        "source.port": integer(_windows.value(data, "IpPort", "ClientPort")) or None,
        "resource.name": process or host,
        "resource.type": "process" if process else ("host" if host else None),
        "error.code": status if outcome == FAILURE else None,
    })


SETUP = _windows.SETUP_FORWARDER % {"channel": "Security", "source": "windows:security"}

# The first sample is NXLog's JSON example of event 4624 from
# https://docs.nxlog.co/integrate/windows-eventlog.html, unchanged. The second is the
# XML example of event 4625 from the Microsoft page above, turned into JSON field by
# field. The third uses the Winlogbeat field names for event 4720.
SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "EventTime": "2026-01-30T10:12:02.577206+01:00",
        "Hostname": "SRV-AD.domain.local",
        "Keywords": "9232379236109516800",
        "EventID": 4624,
        "SourceName": "Microsoft-Windows-Security-Auditing",
        "RecordNumber": 2593,
        "ActivityID": "{9F55F44E-A0CE-0003-C2F4-559FCEA0D801}",
        "ExecutionProcessID": 636,
        "ExecutionThreadID": 860,
        "Channel": "Security",
        "Category": "Logon",
        "SubjectUserSid": "S-1-0-0",
        "SubjectUserName": "-",
        "SubjectDomainName": "-",
        "SubjectLogonId": "0x0",
        "TargetUserSid": "S-1-5-21-1241979678-2462307911-3370647597-1103",
        "TargetUserName": "PC1$",
        "TargetDomainName": "DOMAIN.LOCAL",
        "TargetLogonId": "0x121334",
        "LogonType": "3",
        "LogonProcessName": "Kerberos",
        "AuthenticationPackageName": "Kerberos",
        "WorkstationName": "-",
        "LogonGuid": "{72e0f6ab-7332-5b0f-7ecb-96939bff476e}",
        "TransmittedServices": "-",
        "LmPackageName": "-",
        "KeyLength": "0",
        "ProcessId": "0x0",
        "ProcessName": "-",
        "IpAddress": "192.168.1.100",
        "IpPort": "49732",
        "ImpersonationLevel": "%%1840",
        "RestrictedAdminMode": "-",
        "TargetOutboundUserName": "-",
        "TargetOutboundDomainName": "-",
        "VirtualAccount": "%%1843",
        "TargetLinkedLogonId": "0x0",
        "ElevatedToken": "%%1842",
        "EventReceivedTime": "2026-01-30T10:12:51.919931+01:00",
    },
    {
        "Event": {
            "System": {
                "Provider": {"Name": "Microsoft-Windows-Security-Auditing",
                             "Guid": "{54849625-5478-4994-A5BA-3E3B0328C30D}"},
                "EventID": 4625,
                "Version": 0,
                "Level": 0,
                "Task": 12546,
                "Opcode": 0,
                "Keywords": "0x8010000000000000",
                "TimeCreated": {"SystemTime": "2015-09-08T22:54:54.962511700Z"},
                "EventRecordID": 229977,
                "Execution": {"ProcessID": 516, "ThreadID": 3240},
                "Channel": "Security",
                "Computer": "DC01.contoso.local",
            },
            "EventData": {
                "SubjectUserSid": "S-1-5-18",
                "SubjectUserName": "DC01$",
                "SubjectDomainName": "CONTOSO",
                "SubjectLogonId": "0x3e7",
                "TargetUserSid": "S-1-0-0",
                "TargetUserName": "Auditor",
                "TargetDomainName": "CONTOSO",
                "Status": "0xc0000234",
                "FailureReason": "%%2307",
                "SubStatus": "0x0",
                "LogonType": "2",
                "LogonProcessName": "User32",
                "AuthenticationPackageName": "Negotiate",
                "WorkstationName": "DC01",
                "TransmittedServices": "-",
                "LmPackageName": "-",
                "KeyLength": "0",
                "ProcessId": "0x1bc",
                "ProcessName": "C:\\Windows\\System32\\winlogon.exe",
                "IpAddress": "127.0.0.1",
                "IpPort": "0",
            },
        },
    },
    {
        "@timestamp": "2026-12-20T12:02:11.418Z",
        "event": {"code": "4720", "kind": "event",
                  "provider": "Microsoft-Windows-Security-Auditing"},
        "host": {"name": "dc01.example.com"},
        "log": {"level": "information"},
        "message": "A user account was created.",
        "winlog": {
            "channel": "Security",
            "computer_name": "dc01.example.com",
            "event_id": "4720",
            "keywords": ["Audit Success"],
            "provider_name": "Microsoft-Windows-Security-Auditing",
            "record_id": 310442,
            "task": "User Account Management",
            "event_data": {
                "SubjectUserName": "alice",
                "SubjectDomainName": "EXAMPLE",
                "SubjectUserSid": "S-1-5-21-1111111111-2222222222-3333333333-1104",
                "SubjectLogonId": "0x8a3f1",
                "TargetUserName": "svc-backup2",
                "TargetDomainName": "EXAMPLE",
                "TargetSid": "S-1-5-21-1111111111-2222222222-3333333333-1188",
                "SamAccountName": "svc-backup2",
                "PrivilegeList": "-",
            },
        },
    },
)

SOURCE = register(SourceType(
    id="windows:security",
    title="Windows Security event log",
    category="endpoint",
    connection=("s3", "push"),
    default_format="jsonl",
    timestamp_paths=_windows.TIMESTAMP_PATHS,
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
