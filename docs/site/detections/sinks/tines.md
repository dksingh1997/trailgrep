---
title: Tines sink
description: Start a Tines story from each alert by sending the detection to a Tines webhook action.
order: 90
---

# Tines sink

The Tines sink sends each alert to a Webhook action in a Tines story. Use it when a story
should enrich, triage or respond to the alert. It is the [webhook sink](webhook.md) with
the settings Tines needs, so the body and the headers are the same.

> **Note** Status: tested here only against the webhook request format described on the webhook sink page, with a URL in the form Tines documents, not against the live service. The setup steps in Tines were not run for this page.

## Set up

1. In your Tines story, add a **Webhook** action.
1. Copy the action's webhook URL into `webhook_url`. The URL contains the action's path
   and secret, so treat it as a password.
1. Optional: set `hmac_secret` and check the signature in the story, as the
   [webhook sink](webhook.md#verify-the-signature) page describes.

## Configure the sink

```yaml
name: tines-triage
type: tines
config:
  webhook_url: https://example-tenant.tines.com/webhook/0123456789abcdef0123456789abcdef/fedcba9876543210fedcba9876543210
```

See [Sinks](../sinks.md) for how to create a sink and for the options every sink shares.

## Fields

| Field | Type | Required | Secret | Description |
|---|---|---|---|---|
| `webhook_url` | url | yes | yes | URL of a Webhook action in your Tines story. The URL contains its secret. |
| `hmac_secret` | secret | no | yes | Optional. Adds the Trailgrep signature headers for a story that checks them. |

## What is sent

This is the request for the sample alert on the
[alert formatting](../alert-formatting.md) page. The path of the URL is hidden because it
is the credential.

```text
POST https://example-tenant.tines.com/[redacted]
Content-Type: application/json
User-Agent: trailgrep-sinks/1
X-Trailgrep-Event: alert.triggered
Idempotency-Key: 19ec0812bfe03d89ce0b6e5f2ea52dfa

{
  "_time": "2026-12-20T10:05:00.000Z",
  "_type": "trailgrep:detection",
  "count": 1,
  "detection_id": "d_01JFM3Z8Q4X7T2V9B6KDNRHW5C",
  "fields": [{"label": "Source IP", "value": "198.51.100.7"}],
  "group": {"userIdentity.arn": "arn:aws:iam::111122223333:user/alice"},
  "latency_ms": 840,
  "mode": "stream",
  "rule_id": "aws.iam.access-key-created-for-another-user",
  "rule_name": "IAM access key created for another user",
  "samples": [
    {
      "_time": "2026-12-20T10:01:00.000Z",
      "_type": "aws:cloudtrail",
      "eventName": "CreateAccessKey",
      "requestParameters": {"userName": "deploy-bot"},
      "sourceIPAddress": "198.51.100.7",
      "userIdentity": {"arn": "arn:aws:iam::111122223333:user/alice", "userName": "alice"}
    }
  ],
  "severity": "high",
  "status": "active",
  "tags": ["attack.persistence", "attack.t1098.001"],
  "title": "Access key created for deploy-bot by arn:aws:iam::111122223333:user/alice",
  "trailgrep": {
    "alert_url": "https://trailgrep.example.com/alerts/d_01JFM3Z8Q4X7T2V9B6KDNRHW5C",
    "event": "alert.triggered",
    "runbook": "https://example.com/runbooks/iam-keys",
    "text": "A principal created an access key for a different IAM user, a common persistence step.\n\n1 matching event in 5m for userIdentity.arn = arn:aws:iam::111122223333:user/alice.",
    "title": "Access key created for deploy-bot by arn:aws:iam::111122223333:user/alice",
    "version": 1
  },
  "window_end": "2026-12-20T10:05:00.000Z",
  "window_start": "2026-12-20T10:00:00.000Z"
}
```

In the story, the fields of the alert are under the webhook action's `body`. For example
the rule ID is `body.rule_id` and the first sample event is `body.samples[0]`. The
`trailgrep` object and the request headers are described on the
[webhook sink](webhook.md#what-is-sent) page.

- `X-Trailgrep-Event` tells the story what happened: `alert.triggered`, `alert.resolved`,
  `alert.test`, `alert.digest` or `alert.rate_limit_summary`. Branch on it so that a test
  alert does not start a response.
- `Idempotency-Key` is the same for every attempt to deliver one alert. Use it to
  deduplicate if a retry reaches the story twice.

## Responses and retries

- Any `2xx` response counts as delivered.
- `408`, `425`, `429` and `5xx` responses, timeouts and connection errors are retried with
  backoff. Other `4xx` responses fail at once. A `404` usually means the webhook URL
  changed.

## Limits

- The body is always the detection record. To send another body, use the
  [webhook sink](webhook.md) with `body_template` and the same URL.
- A `2xx` says the webhook action received the event. Trailgrep does not see whether the
  rest of the story succeeded.
