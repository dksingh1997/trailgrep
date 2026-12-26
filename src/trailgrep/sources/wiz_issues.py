"""Wiz issues (`wiz:issues`).

Documentation: https://docs.wiz.io/dev/api-reference (Issues; sign-in required) and the
public description of Wiz issues on https://www.wiz.io/.

BETA: the record shape is the one Wiz's SIEM integrations request from the `issuesV2`
query (`id`, `sourceRule`, `severity`, `status`, `createdAt`, `statusChangedAt`,
`entitySnapshot`, `projects`). The same object arrives from a Wiz automation rule that
posts to a webhook, nested under `issue`; both are read. It has not been checked
against a live tenant; the normaliser copes with missing parts.

An issue is an observation about a resource, not something a user did, so there is no
outcome. One event is delivered when an issue is created and one each time its status
changes.
"""

from __future__ import annotations

from typing import Any, Dict, Tuple

from . import SourceType, register
from ._common import as_dict, ecs, first, safe, text

_PLATFORMS = {"aws": "aws", "azure": "azure", "gcp": "gcp", "oci": "oci",
              "alibaba": "alibaba", "kubernetes": "kubernetes"}


@safe
def normalize(event: Dict[str, Any]) -> Dict[str, Any]:
    """Map one issue to the `ecs` object. `event.action` is the issue's status."""
    issue = as_dict(event.get("issue")) or event
    rule = as_dict(issue.get("sourceRule")) or as_dict(issue.get("control"))
    entity = as_dict(issue.get("entitySnapshot")) or as_dict(event.get("resource"))
    platform = text(entity.get("cloudPlatform"))
    return ecs({
        "event.action": text(issue.get("status")),
        "event.provider": "wiz",
        "cloud.provider": _PLATFORMS.get(platform.lower(), platform.lower())
        if platform else None,
        "cloud.account.id": first(entity.get("subscriptionExternalId"),
                                  entity.get("subscriptionId")),
        "cloud.region": text(entity.get("region")),
        "resource.name": first(entity.get("name"), entity.get("providerId"),
                               entity.get("externalId")),
        "resource.type": first(entity.get("nativeType"), entity.get("type")),
        "error.code": text(issue.get("severity")),
        "error.message": first(rule.get("name"), rule.get("id")),
    })


SETUP = """\
**Pull (API).**

1. In the Wiz portal open **Settings > Access management > Service accounts** and add a
   service account of type **Custom integration (GraphQL API)**.
2. Give it only the API scope `read:issues`. Copy the client ID and the client secret;
   the secret is shown once.
3. Open your user menu and choose **Tenant info**. Copy the **API endpoint URL**, for
   example `https://api.us17.app.wiz.io/graphql`.
4. In Trailgrep add a pull source of type `wiz:issues` and enter the API endpoint URL, the
   client ID and the client secret.
5. Trailgrep polls every few minutes and reads issues whose status changed since the last
   poll. The first poll reads the last 24 hours.

**Webhook (push).**

1. Create a push receiver of type `wiz:issues` in Trailgrep and copy its URL and token.
2. In the Wiz portal open **Settings > Integrations**, add a **Webhook** integration,
   paste the receiver URL and choose bearer-token authentication with the token.
3. Open **Policies > Automation rules** and add a rule that sends issues to that
   webhook when they are created or their status changes.
"""

SAMPLES: Tuple[Dict[str, Any], ...] = (
    {
        "id": "f0a1b2c3-d4e5-4f60-8a7b-9c0d1e2f3a4b",
        "sourceRule": {"__typename": "Control", "id": "wc-id-1335",
                       "name": "Publicly exposed VM with a high-privilege role and a "
                               "critical vulnerability"},
        "type": "TOXIC_COMBINATION",
        "createdAt": "2026-12-20T11:02:44.510000Z",
        "updatedAt": "2026-12-20T11:58:02.000000Z",
        "statusChangedAt": "2026-12-20T11:02:44.510000Z",
        "dueAt": "2026-12-27T11:02:44.510000Z",
        "resolvedAt": None,
        "status": "OPEN",
        "severity": "CRITICAL",
        "projects": [{"id": "prj-01", "name": "Payments", "slug": "payments",
                      "businessUnit": "Finance", "riskProfile": {"businessImpact": "HBI"}}],
        "entitySnapshot": {
            "id": "e9d8c7b6-a5f4-4e3d-8c2b-1a0f9e8d7c6b", "type": "VIRTUAL_MACHINE",
            "nativeType": "ec2#instance", "name": "payments-api-01", "status": "Active",
            "cloudPlatform": "AWS", "region": "us-east-1",
            "cloudProviderURL": "https://console.aws.amazon.com/ec2/home?region=us-east-1"
                                "#InstanceDetails:instanceId=i-0123456789abcdef0",
            "providerId": "arn:aws:ec2:us-east-1:111122223333:instance/i-0123456789abcdef0",
            "subscriptionExternalId": "111122223333", "subscriptionName": "prod-payments",
            "tags": {"team": "payments"}},
        "serviceTickets": [],
        "notes": [],
    },
    {
        "id": "0b1c2d3e-4f5a-4b6c-8d7e-9f0a1b2c3d4e",
        "sourceRule": {"__typename": "Control", "id": "wc-id-812",
                       "name": "Storage bucket readable by anyone on the internet"},
        "type": "CLOUD_CONFIGURATION",
        "createdAt": "2026-12-18T08:15:00.000000Z",
        "updatedAt": "2026-12-20T10:31:09.000000Z",
        "statusChangedAt": "2026-12-20T10:31:09.000000Z",
        "resolvedAt": "2026-12-20T10:31:09.000000Z",
        "status": "RESOLVED",
        "severity": "HIGH",
        "projects": [],
        "entitySnapshot": {
            "id": "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d", "type": "BUCKET",
            "nativeType": "storage.googleapis.com/Bucket", "name": "example-exports",
            "cloudPlatform": "GCP", "region": "europe-west1",
            "providerId": "//storage.googleapis.com/example-exports",
            "subscriptionExternalId": "example-project-123456",
            "subscriptionName": "example-project"},
        "serviceTickets": [{"externalId": "SEC-2041", "name": "Close public bucket",
                            "url": "https://tickets.example.com/browse/SEC-2041"}],
        "notes": [{"createdAt": "2026-12-19T09:00:00Z", "text": "Owner notified.",
                   "user": {"name": "Bob Example", "email": "bob@example.com"}}],
    },
    {
        # The same object as a Wiz automation rule posts it to a webhook.
        "trigger": {"source": "ISSUES", "type": "Created", "ruleName": "Send to SIEM"},
        "issue": {
            "id": "7e6d5c4b-3a2f-4e1d-9c0b-8a7f6e5d4c3b",
            "status": "IN_PROGRESS",
            "severity": "MEDIUM",
            "created": "2026-12-20T09:47:30Z",
            "statusChangedAt": "2026-12-20T11:12:00Z",
            "projects": "Platform",
        },
        "control": {"id": "wc-id-470", "name": "Container running as root"},
        "resource": {"id": "c3b2a1f0-e9d8-4c7b-a6f5-e4d3c2b1a0f9", "name": "billing-worker",
                     "type": "CONTAINER", "cloudPlatform": "Azure",
                     "subscriptionId": "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
                     "region": "westeurope"},
    },
)

SOURCE = register(SourceType(
    id="wiz:issues",
    title="Wiz issues",
    category="cloud",
    connection=("pull", "push"),
    default_format="jsonl",
    timestamp_paths=("statusChangedAt", "issue.statusChangedAt", "updatedAt", "createdAt",
                     "issue.created"),
    normalize=normalize,
    setup=SETUP,
    samples=SAMPLES,
))
