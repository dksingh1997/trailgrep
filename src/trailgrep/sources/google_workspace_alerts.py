"""Google Workspace Alert Center alerts (`google:alerts`).

Documentation:
https://developers.google.com/workspace/admin/alertcenter/reference/rest/v1beta1/alerts
https://developers.google.com/workspace/admin/alertcenter/reference/alert-types
"""

from __future__ import annotations

from typing import Any, Dict, Tuple

from . import SourceType, register
from ._common import UNKNOWN, as_dict, dig, ecs, email, first, ip, safe, text


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one Alert Center alert to the `ecs` object.

    The shape of `data` depends on the alert type. The mapping reads the few fields
    that the common types share: the affected user, a login address, the sender of a
    reported message and the first device of a device alert.
    """
    data = as_dict(event.get("data"))
    sender = as_dict(data.get("maliciousEntity"))
    device = as_dict(dig(data, "events", 0))
    message = as_dict(dig(data, "messages", 0))
    user = first(data.get("email"), sender.get("fromHeader"),
                 dig(sender, "entity", "emailAddress"))
    device_name = first(device.get("deviceId"), device.get("serialNumber"),
                        device.get("resourceId"))
    return ecs({
        "event.action": text(event.get("type")),
        # An alert reports that something was noticed, not whether it succeeded.
        "event.outcome": UNKNOWN,
        "event.provider": first(event.get("source"), "Google Workspace Alert Center"),
        "user.name": user,
        "user.email": email(user),
        "user.target.name": text(message.get("recipient")),
        "source.ip": ip(dig(data, "loginDetails", "ipAddress")),
        "resource.name": device_name,
        "resource.type": "device" if device_name else None,
    })


SETUP = """\
1. In the Google Cloud console, create (or reuse) a project and enable the **Google
   Workspace Alert Center API** for it.
2. Create a service account in that project. Under **Keys** add a key of type JSON and
   keep the downloaded file; it is entered into Trailgrep in step 5.
3. Copy the service account's **Unique ID** (its client ID). In the Workspace Admin
   console go to **Security > Access and data control > API controls > Manage
   domain-wide delegation**. Add that client ID with exactly one scope:
   `https://www.googleapis.com/auth/apps.alerts`. Google offers no narrower or
   read-only scope for the Alert Center, so grant nothing else.
4. Choose the administrator the service account acts as. A custom admin role with only
   the **Alert Center > View access** privilege is enough; do not use a super admin.
5. In Trailgrep add a pull source of type `google:alerts`. Paste the whole JSON key file
   and enter the administrator's email address. Enter the customer ID only if the
   administrator belongs to a different customer than the alerts. Trailgrep signs the
   service account's requests itself and stores the key encrypted.
6. Trailgrep polls for alerts by creation time and keeps its place between polls. The first
   poll reads the last 24 hours. An alert is collected once, when it is created; later
   changes to its status or assignee are not collected again.
"""

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "customerId": "01exmpl2",
        "alertId": "a1b2c3d4-0001-4e5f-8a9b-000000000001",
        "createTime": "2026-12-20T09:14:33.511Z",
        "startTime": "2026-12-20T09:12:02Z",
        "endTime": "2026-12-20T09:12:02Z",
        "type": "Suspicious login",
        "source": "Google identity",
        "data": {
            "@type": "type.googleapis.com/google.apps.alertcenter.type.AccountWarning",
            "email": "alice@example.com",
            "loginDetails": {"loginTime": "2026-12-20T09:12:02Z", "ipAddress": "203.0.113.80"},
        },
        "securityInvestigationToolLink": "",
        "deleted": False,
        "metadata": {
            "customerId": "01exmpl2",
            "alertId": "a1b2c3d4-0001-4e5f-8a9b-000000000001",
            "status": "NOT_STARTED",
            "updateTime": "2026-12-20T09:14:33.511Z",
            "severity": "MEDIUM",
            "etag": "exampleEtag0001=",
        },
        "updateTime": "2026-12-20T09:14:33.511Z",
        "etag": "exampleEtag0001=",
    },
    {
        "customerId": "01exmpl2",
        "alertId": "a1b2c3d4-0002-4e5f-8a9b-000000000002",
        "createTime": "2026-12-20T10:41:07.020Z",
        "startTime": "2026-12-20T10:35:00Z",
        "endTime": "2026-12-20T10:40:00Z",
        "type": "User reported phishing",
        "source": "Gmail phishing",
        "data": {
            "@type": "type.googleapis.com/google.apps.alertcenter.type.MailPhishing",
            "domainId": {"customerPrimaryDomain": "example.com"},
            "maliciousEntity": {
                "fromHeader": "billing@example.net",
                "displayName": "Accounts Payable",
                "entity": {"emailAddress": "billing@example.net",
                           "displayName": "Accounts Payable"},
            },
            "messages": [
                {
                    "messageId": "<20261220103500.000001@example.net>",
                    "md5HashMessageBody": "0cc175b9c0f1b6a831c399e269772661",
                    "messageBodySnippet": "Your invoice is overdue. Sign in to review.",
                    "md5HashSubject": "92eb5ffee6ae2fec3ad71c777531578f",
                    "subjectText": "Overdue invoice 4471",
                    "attachmentsSha256Hash": [],
                    "recipient": "bob@example.com",
                    "date": "2026-12-20T10:35:00Z",
                }
            ],
            "isInternal": False,
            "systemActionType": "NO_OPERATION",
        },
        "deleted": False,
        "metadata": {
            "customerId": "01exmpl2",
            "alertId": "a1b2c3d4-0002-4e5f-8a9b-000000000002",
            "status": "IN_PROGRESS",
            "assignee": "admin@example.com",
            "updateTime": "2026-12-20T10:55:12.300Z",
            "severity": "HIGH",
            "etag": "exampleEtag0002=",
        },
        "updateTime": "2026-12-20T10:55:12.300Z",
        "etag": "exampleEtag0002=",
    },
    {
        "customerId": "01exmpl2",
        "alertId": "a1b2c3d4-0003-4e5f-8a9b-000000000003",
        "createTime": "2026-12-20T11:20:45.900Z",
        "startTime": "2026-12-20T11:19:30Z",
        "type": "Device compromised",
        "source": "Mobile device management",
        "data": {
            "@type": "type.googleapis.com/google.apps.alertcenter.type.DeviceCompromised",
            "email": "carol@example.com",
            "events": [
                {
                    "deviceId": "example-device-0003",
                    "serialNumber": "EXAMPLESERIAL03",
                    "deviceType": "ANDROID",
                    "deviceModel": "Pixel 9",
                    "resourceId": "AFiQxQ8exampleResource0003",
                    "iosVendorId": "",
                    "deviceCompromisedState": "Compromised",
                }
            ],
        },
        "deleted": False,
        "metadata": {
            "customerId": "01exmpl2",
            "alertId": "a1b2c3d4-0003-4e5f-8a9b-000000000003",
            "status": "NOT_STARTED",
            "updateTime": "2026-12-20T11:20:45.900Z",
            "severity": "HIGH",
            "etag": "exampleEtag0003=",
        },
        "updateTime": "2026-12-20T11:20:45.900Z",
        "etag": "exampleEtag0003=",
    },
)

SOURCE = register(SourceType(
    id="google:alerts",
    title="Google Workspace Alert Center",
    category="identity",
    connection=("pull",),
    default_format="jsonl",
    timestamp_paths=("createTime", "startTime"),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
