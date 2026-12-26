---
title: Torq sink
description: Start a Torq workflow from each alert by sending the detection to a Torq webhook trigger.
order: 100
---

# Torq sink

The Torq sink sends each alert to a webhook trigger in Torq. Use it when a Torq workflow
should enrich, triage or respond to the alert. It is the [webhook sink](webhook.md) with
the settings Torq needs, so the body and the headers are the same.

> **Note** Status: tested here only against the webhook request format described on the webhook sink page, with a URL in the form Torq documents, not against the live service. The setup steps in Torq were not run for this page.

## Set up

1. In Torq, create a webhook integration and use it as the trigger of a workflow.
1. Copy the webhook URL into `webhook_url`. Treat it as a password.
1. If you turned on authentication headers for the webhook in Torq, add the same header
   name and value under `headers`.

## Configure the sink

```yaml
name: torq-triage
type: torq
config:
  webhook_url: https://hooks.torq.io/v1/webhooks/00000000-0000-0000-0000-000000000000
  headers:
    X-Example-Auth: example-header-secret
```

See [Sinks](../sinks.md) for how to create a sink and for the options every sink shares.

## Fields

| Field | Type | Required | Secret | Description |
|---|---|---|---|---|
| `webhook_url` | url | yes | yes | URL of a webhook integration in Torq. |
| `headers` | map | no | no | Extra request headers, for example the authentication header your Torq webhook requires. Values are stored as secrets. |

Every value under `headers` is treated as a secret. It is never returned by the API and
never written to a delivery record. A value may not contain a line break.

## What is sent

This is the request for the sample alert on the
[alert formatting](../alert-formatting.md) page. The path of the URL and the value of the
custom header are hidden because they are credentials.

```text
POST https://hooks.torq.io/[redacted]
Content-Type: application/json
User-Agent: trailgrep-sinks/1
X-Trailgrep-Event: alert.triggered
X-Example-Auth: [redacted]
Idempotency-Key: 2dd2096b1f7ff3174a8e3aeb74b668e7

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

In the workflow, the alert is the trigger event. The `trailgrep` object and the request
headers are described on the [webhook sink](webhook.md#what-is-sent) page.

- `X-Trailgrep-Event` tells the workflow what happened: `alert.triggered`, `alert.resolved`,
  `alert.test`, `alert.digest` or `alert.rate_limit_summary`. Add a condition on it so
  that a test alert does not start a response.
- `Idempotency-Key` is the same for every attempt to deliver one alert. Use it to
  deduplicate if a retry reaches the workflow twice.

## Responses and retries

- Any `2xx` response counts as delivered.
- `408`, `425`, `429` and `5xx` responses, timeouts and connection errors are retried with
  backoff. Other `4xx` responses fail at once. A `401` or `403` usually means the
  authentication header is missing or wrong.

## Limits

- The body is always the detection record. To send another body, use the
  [webhook sink](webhook.md) with `body_template` and the same URL.
- The sink does not sign requests. Use the [webhook sink](webhook.md) with `hmac_secret`
  if the workflow must verify a signature.
- A `2xx` says the trigger received the event. Trailgrep does not see whether the workflow
  succeeded.
