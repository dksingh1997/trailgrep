---
title: Splunk HEC sink
description: Send each alert as an event to a Splunk HTTP Event Collector so that detections are searchable in Splunk.
order: 80
---

# Splunk HEC sink

The Splunk HEC sink sends each alert to a Splunk HTTP Event Collector as one event. Use it
when Splunk stays your place for alert review or reporting while Trailgrep runs the
detections, or to keep a second copy of every detection.

> **Note** Status: tested here only against Splunk's documented HTTP Event Collector request format, not against the live service. The setup steps in Splunk were not run for this page.

## Set up

1. In Splunk, enable the HTTP Event Collector and create a token.
1. Allow the token to write to the index you want, and note the index name.
1. Copy the token into `token` and the collector's base URL into `url`. The collector
   usually listens on port 8088.

## Configure the sink

```yaml
name: splunk-detections
type: splunk_hec
config:
  url: https://splunk.example.com:8088
  token: 00000000-0000-0000-0000-000000000000
  index: security_alerts
```

See [Sinks](../sinks.md) for how to create a sink and for the options every sink shares.

## Fields

| Field | Type | Required | Secret | Description |
|---|---|---|---|---|
| `url` | url | yes | no | Base URL of the collector, for example https://splunk.example.com:8088. |
| `token` | secret | yes | yes | HEC token. |
| `index` | string | no | no | Target index. Default: the token's default index. |
| `source` | string | no | no | Value of the source field. Default: `trailgrep`. |
| `sourcetype` | string | no | no | Value of the sourcetype field. Default: `trailgrep:detection`. |
| `host` | string | no | no | Value of the host field. Default: `trailgrep`. |

You can give `url` with or without the path. The sink always posts to
`/services/collector/event`.

## What is sent

This is the request for the sample alert on the
[alert formatting](../alert-formatting.md) page. The `Authorization` header carries the
token in the `Splunk` scheme and is hidden here.

```text
POST https://splunk.example.com:8088/services/collector/event
Content-Type: application/json
User-Agent: trailgrep-sinks/1
Authorization: [redacted]

{
  "event": {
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
  },
  "host": "trailgrep",
  "index": "security_alerts",
  "source": "trailgrep",
  "sourcetype": "trailgrep:detection",
  "time": 1797761100.0
}
```

- `event` is the detection record with a `trailgrep` object added. The
  [webhook sink](webhook.md) page describes that object.
- `time` is the detection time in epoch seconds, so the event is indexed at the time of
  the detection and not at the time of delivery.
- `index` is sent only when you set it. Without it Splunk uses the token's default index.
- When the alert is closed in Trailgrep, the sink sends the record again with
  `trailgrep.event` set to `alert.resolved`.

## Responses and retries

- Splunk answers `200` with `{"text":"Success","code":0}`.
- `429`, `503` and other `5xx` responses are retried with backoff. Splunk answers `503`
  when its queues are full.
- `400`, `401` and `403` mean the request, the token or the index is wrong. They are not
  retried.

## Limits

- The sink does not use indexer acknowledgment. A `200` means the collector took the
  event, not that it was indexed.
- One request carries one alert. A digest is sent as one event that lists its alerts.
- A collector with a self-signed certificate fails the certificate check. There is no
  setting to skip the check; install a certificate your server trusts.
