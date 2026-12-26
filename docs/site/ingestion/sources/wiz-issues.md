---
title: "Wiz issues"
description: "Connect Wiz issues to Trailgrep as source type wiz:issues, check a sample event and its normalized fields, and start from three example queries."
order: 10
---

# Wiz issues

Wiz issues (`wiz:issues`).

Events of this source type are stored with `_type` set to `wiz:issues`. It is listed under Cloud in the [source catalog](index.md).

## How logs arrive

- **Connection** `pull`: Trailgrep polls the vendor API on a schedule and keeps its place between polls.
- **Connection** `push`: the sender posts events to a Trailgrep receiver.
- **Files instead of the API**: a bucket connection reads this source type too, from files that hold the same records as the API returns, one JSON object per line and unchanged, gzipped or not. The vendor writes no such files itself: a collector that you run does. See [Open-source collectors](../open-source-collectors.md).
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: the first of `statusChangedAt`, `issue.statusChangedAt`, `updatedAt`, `createdAt` and `issue.created` that holds a time.

## Set up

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

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "id": "f0a1b2c3-d4e5-4f60-8a7b-9c0d1e2f3a4b",
  "sourceRule": {
    "__typename": "Control",
    "id": "wc-id-1335",
    "name": "Publicly exposed VM with a high-privilege role and a critical vulnerability"
  },
  "type": "TOXIC_COMBINATION",
  "createdAt": "2026-12-20T11:02:44.510000Z",
  "updatedAt": "2026-12-20T11:58:02.000000Z",
  "statusChangedAt": "2026-12-20T11:02:44.510000Z",
  "dueAt": "2026-12-27T11:02:44.510000Z",
  "resolvedAt": null,
  "status": "OPEN",
  "severity": "CRITICAL",
  "projects": [
    {
      "id": "prj-01",
      "name": "Payments",
      "slug": "payments",
      "businessUnit": "Finance",
      "riskProfile": {
        "businessImpact": "HBI"
      }
    }
  ],
  "entitySnapshot": {
    "id": "e9d8c7b6-a5f4-4e3d-8c2b-1a0f9e8d7c6b",
    "type": "VIRTUAL_MACHINE",
    "nativeType": "ec2#instance",
    "name": "payments-api-01",
    "status": "Active",
    "cloudPlatform": "AWS",
    "region": "us-east-1",
    "cloudProviderURL": "https://console.aws.amazon.com/ec2/home?region=us-east-1#InstanceDetails:instanceId=i-0123456789abcdef0",
    "providerId": "arn:aws:ec2:us-east-1:111122223333:instance/i-0123456789abcdef0",
    "subscriptionExternalId": "111122223333",
    "subscriptionName": "prod-payments",
    "tags": {
      "team": "payments"
    }
  },
  "serviceTickets": [],
  "notes": []
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.cloud.account.id` | `111122223333`, `example-project-123456`, `0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d` |
| `ecs.cloud.provider` | `aws`, `gcp`, `azure` |
| `ecs.cloud.region` | `us-east-1`, `europe-west1`, `westeurope` |
| `ecs.error.code` | `CRITICAL`, `HIGH`, `MEDIUM` |
| `ecs.error.message` | `Publicly exposed VM with a high-privilege role and a crit...`, `Storage bucket readable by anyone on the internet` |
| `ecs.event.action` | `OPEN`, `RESOLVED`, `IN_PROGRESS` |
| `ecs.event.provider` | `wiz` |
| `ecs.resource.name` | `payments-api-01`, `example-exports`, `billing-worker` |
| `ecs.resource.type` | `ec2#instance`, `storage.googleapis.com/Bucket`, `CONTAINER` |

## Example queries

Count `OPEN` events by `entitySnapshot.name`.

```query
_type=wiz:issues status=OPEN | stats count() by entitySnapshot.name
```

See what happened to one resource, counted by action.

```query
_type=wiz:issues ecs.resource.name=billing-worker | stats count() by ecs.event.action
```

Count events by action.

```query
_type=wiz:issues | stats count() by ecs.event.action | sort -count | limit 20
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
