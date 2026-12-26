"""Microsoft 365 unified audit log records (`m365:audit`).

Documentation:
https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-reference
https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-schema
"""

from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from . import SourceType, register
from ._common import FAILURE, SUCCESS, UNKNOWN, ecs, email, first, ip, safe, text

_OUTCOMES = {"succeeded": SUCCESS, "success": SUCCESS, "partiallysucceeded": SUCCESS,
             "true": SUCCESS, "failed": FAILURE, "failure": FAILURE, "false": FAILURE}
# Workloads whose ObjectId names the user that was acted upon.
_DIRECTORY = ("azureactivedirectory",)


def _outcome(event: Dict[str, Any]) -> str:
    """Microsoft warns that `ResultStatus` of a sign-in only describes the HTTP call, so
    the operation name and the error code of a sign-in record win over it."""
    operation = (text(event.get("Operation")) or "").lower()
    code = text(event.get("ErrorCode"))
    if operation == "userloginfailed" or (code is not None and code != "0"):
        return FAILURE
    status = event.get("ResultStatus")
    if isinstance(status, bool):
        return SUCCESS if status else FAILURE
    return _OUTCOMES.get((text(status) or "").lower(), UNKNOWN)


def _resource_type(event: Dict[str, Any]) -> Optional[str]:
    return first(event.get("ItemType"), event.get("Workload"))


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one audit record to the `ecs` object."""
    outcome = _outcome(event)
    failed = outcome == FAILURE
    user = text(event.get("UserId"))
    target = text(event.get("ObjectId"))
    directory = (text(event.get("Workload")) or "").lower() in _DIRECTORY
    code = text(event.get("ErrorCode"))
    return ecs({
        "event.action": text(event.get("Operation")),
        "event.outcome": outcome,
        "event.provider": "m365",
        "user.name": user,
        "user.id": text(event.get("UserKey")),
        "user.email": email(user),
        "user.target.name": target if directory and email(target) and target != user else None,
        "source.ip": first(ip(event.get("ClientIP")), ip(event.get("ClientIPAddress")),
                           ip(event.get("ActorIpAddress"))),
        "user_agent.original": text(event.get("UserAgent")),
        "resource.name": target,
        "resource.type": _resource_type(event) if target else None,
        "error.code": code if failed and code != "0" else None,
        "error.message": text(event.get("LogonError")) if failed else None,
    })


SETUP = """\
1. Make sure auditing is on: in the Microsoft Purview portal open **Audit**. If a
   banner offers **Start recording user and admin activity**, choose it. Without
   unified audit logging the API has nothing to return.
2. In the Microsoft Entra admin center open **Entra ID > App registrations > New
   registration**. Name it, keep it single tenant and register it. Copy the
   **Application (client) ID** and the **Directory (tenant) ID** from its overview.
3. Open **API permissions > Add a permission > Office 365 Management APIs >
   Application permissions** and add `ActivityFeed.Read` ("Read activity data for
   your organization"). Remove the default `User.Read`. Then choose **Grant admin
   consent**. This is the only permission the audit feed needs and it is read-only.
   Add `ActivityFeed.ReadDlp` only if you list the `DLP.All` content type: it exposes
   the sensitive text that matched a data loss prevention rule.
4. Open **Certificates & secrets > New client secret**, choose an expiry and copy the
   secret **Value**. It is shown once. The source stops when the secret expires.
5. In Trailgrep add a pull source of type `m365:audit` with the tenant ID, the client ID
   and the client secret. By default it reads `Audit.AzureActiveDirectory`,
   `Audit.Exchange`, `Audit.SharePoint` and `Audit.General`.
6. On its first poll Trailgrep starts a subscription for each content type that has none.
   Microsoft says it can take up to 12 hours before a new subscription has content.
   Starting a subscription changes a setting in the tenant, although the permission
   is named "Read"; to avoid that, start the subscriptions yourself and switch
   **Start missing subscriptions** off.
7. Trailgrep then lists and downloads new content every few minutes and keeps its place
   between polls. Microsoft keeps content for 7 days, so a source that is stopped for
   longer than that has a gap. Records can arrive out of order and, rarely, twice.
"""

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "CreationTime": "2026-12-20T09:03:19",
        "Id": "80c76bd2-9d81-4c57-a97a-accfc3443dca",
        "Operation": "UserLoginFailed",
        "OrganizationId": "41463f53-8812-40f4-890f-865bf6e35190",
        "RecordType": 15,
        "ResultStatus": "Succeeded",
        "UserKey": "1153977025279851686@example.com",
        "UserType": 0,
        "Version": 1,
        "Workload": "AzureActiveDirectory",
        "ClientIP": "198.51.100.221",
        "ObjectId": "00000002-0000-0ff1-ce00-000000000000",
        "UserId": "admin@example.com",
        "AzureActiveDirectoryEventType": 1,
        "ExtendedProperties": [{"Name": "RequestType", "Value": "OAuth2:Token"}],
        "ApplicationId": "89bee1f7-5e6e-4d8a-9f3d-ecd601259da7",
        "Client": "Exchange",
        "DeviceProperties": [{"Name": "OS", "Value": "Windows 10"},
                             {"Name": "BrowserType", "Value": "Edge"}],
        "ErrorCode": "50126",
        "LogonError": "InvalidUserNameOrPassword",
    },
    {
        "CreationTime": "2026-12-20T09:04:55",
        "Id": "b567caf0-088e-4c1c-a4ea-633a1e3d66c8",
        "Operation": "Add user.",
        "OrganizationId": "41463f53-8812-40f4-890f-865bf6e35190",
        "RecordType": 8,
        "ResultStatus": "Success",
        "UserKey": "1003BFFD8EC47CA6@example.com",
        "UserType": 0,
        "Version": 1,
        "Workload": "AzureActiveDirectory",
        "ObjectId": "user001@example.com",
        "UserId": "admin@example.com",
        "AzureActiveDirectoryEventType": 1,
        "Actor": [{"ID": "1cef1fdb-ff52-48c4-8e4e-dfb5ea83d357", "Type": 2},
                  {"ID": "admin@example.com", "Type": 5}],
        "Target": [{"ID": "e2b6b9d3-0c4f-4a5e-9b7a-3f1d2c4e5a6b", "Type": 2},
                   {"ID": "user001@example.com", "Type": 5}],
        "ModifiedProperties": [{"Name": "AccountEnabled", "NewValue": "[true]",
                                "OldValue": "[]"}],
    },
    {
        "CreationTime": "2026-12-20T09:41:07",
        "Id": "0f3c2b1a-7d6e-4f5a-8b9c-1a2b3c4d5e6f",
        "Operation": "FileDownloaded",
        "OrganizationId": "41463f53-8812-40f4-890f-865bf6e35190",
        "RecordType": 6,
        "UserKey": "i:0h.f|membership|10032001a42b6f1c@example.com",
        "UserType": 0,
        "Version": 1,
        "Workload": "SharePoint",
        "ClientIP": "203.0.113.18",
        "ObjectId": "https://sharepoint.example.com/sites/finance/Shared Documents/"
                    "budget-2027.xlsx",
        "UserId": "bob@example.com",
        "EventSource": "SharePoint",
        "ItemType": "File",
        "Site": "5a6b7c8d-9e0f-4a1b-8c2d-3e4f5a6b7c8d",
        "UserAgent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15",
        "SiteUrl": "https://sharepoint.example.com/sites/finance/",
        "SourceRelativeUrl": "Shared Documents",
        "SourceFileName": "budget-2027.xlsx",
        "SourceFileExtension": "xlsx",
    },
)

SOURCE = register(SourceType(
    id="m365:audit",
    title="Microsoft 365 unified audit log",
    category="saas",
    connection=("pull",),
    default_format="jsonl",
    timestamp_paths=("CreationTime",),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
