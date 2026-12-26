---
title: PagerDuty sink
description: Open and resolve PagerDuty incidents from alerts with the Events API v2, and control the fields PagerDuty shows.
order: 20
---

# PagerDuty sink

The PagerDuty sink sends a trigger event when a detection rule alerts and a resolve event
when the alert is closed in Trailgrep. Repeats of one alert reach PagerDuty with the same
deduplication key, so they join the open incident instead of opening a new one. Use it for
alerts that must page the person on call.

> **Note** Status: tested here only against PagerDuty's documented Events API v2 request format, not against the live service. The setup steps in PagerDuty were not run for this page.

## Set up

1. In PagerDuty, open the service that should receive alerts.
1. Add an integration of the type **Events API v2**.
1. Copy the integration key (32 characters) into `routing_key`.
1. If your account is in the EU service region, set `region: eu`.

## Configure the sink

```yaml
name: oncall
type: pagerduty
config:
  routing_key: 0123456789abcdef0123456789abcdef
min_severity: high
```

See [Sinks](../sinks.md) for how to create a sink and for the options every sink shares.

## Fields

| Field | Type | Required | Secret | Description |
|---|---|---|---|---|
| `routing_key` | secret | yes | yes | Integration key of an Events API v2 integration (32 characters). |
| `region` | enum | no | no | Service region of your PagerDuty account. Default: `us`. One of: `us`, `eu`. |
| `severity_map` | map | no | no | Trailgrep severity to PagerDuty severity (critical, error, warning, info). |
| `source` | string | no | no | Value of payload.source when the rule does not set one. Default: `trailgrep`. |
| `component` | string | no | no | Value of payload.component. |
| `group` | string | no | no | Value of payload.group. |
| `class` | string | no | no | Value of payload.class. |
| `api_url` | url | no | no | Events endpoint. Overrides region. |

## What is sent

This is the trigger event for the sample alert on the
[alert formatting](../alert-formatting.md) page. The routing key is hidden here the same
way it is hidden in delivery records.

```text
POST https://events.pagerduty.com/v2/enqueue
Content-Type: application/json
User-Agent: trailgrep-sinks/1

{
  "client": "Trailgrep",
  "client_url": "https://trailgrep.example.com/alerts/d_01JFM3Z8Q4X7T2V9B6KDNRHW5C",
  "dedup_key": "aws.iam.access-key-created-for-another-user:977367eda7c4fae3",
  "event_action": "trigger",
  "links": [
    {
      "href": "https://trailgrep.example.com/alerts/d_01JFM3Z8Q4X7T2V9B6KDNRHW5C",
      "text": "View alert in Trailgrep"
    },
    {"href": "https://example.com/runbooks/iam-keys", "text": "Runbook"}
  ],
  "payload": {
    "custom_details": {
      "Source IP": "198.51.100.7",
      "alert_url": "https://trailgrep.example.com/alerts/d_01JFM3Z8Q4X7T2V9B6KDNRHW5C",
      "count": 1,
      "description": "A principal created an access key for a different IAM user, a common persistence step.\n\n1 matching event in 5m for userIdentity.arn = arn:aws:iam::111122223333:user/alice.",
      "detection_id": "d_01JFM3Z8Q4X7T2V9B6KDNRHW5C",
      "group": {"userIdentity.arn": "arn:aws:iam::111122223333:user/alice"},
      "rule_id": "aws.iam.access-key-created-for-another-user",
      "rule_name": "IAM access key created for another user",
      "runbook": "https://example.com/runbooks/iam-keys",
      "severity": "high",
      "tags": ["attack.persistence", "attack.t1098.001"],
      "window_end": "2026-12-20T10:05:00.000Z",
      "window_start": "2026-12-20T10:00:00.000Z"
    },
    "severity": "error",
    "source": "trailgrep",
    "summary": "[HIGH] Access key created for deploy-bot by arn:aws:iam::111122223333:user/alice",
    "timestamp": "2026-12-20T10:05:00.000Z"
  },
  "routing_key": "[redacted]"
}
```

- `dedup_key` is the Trailgrep deduplication key: the rule ID, plus a hash of the group value
  when the rule has `group_by`. Every repeat of the same group carries the same key.
- `payload.summary` is the alert title with the severity in front. PagerDuty accepts 1,024
  characters, so the sink cuts longer titles.
- `payload.custom_details` holds the alert fields by label, then the rule, the group, the
  window, the tags and the plain-text alert body as `description`.
- `links` holds the alert in Trailgrep, the runbook and any `actions` links of the rule.
- `payload.timestamp` is the detection time. It is left out when the detection has no
  readable time, because PagerDuty rejects an event with a timestamp it cannot parse.

## Severity mapping

PagerDuty has four severities. The default mapping is:

| Trailgrep severity | PagerDuty severity |
|---|---|
| `critical` | `critical` |
| `high` | `error` |
| `medium` | `warning` |
| `low` | `info` |
| `info` | `info` |

Change it for one sink with `severity_map`. Severities you leave out keep the default.

```yaml
name: oncall-strict
type: pagerduty
config:
  routing_key: 0123456789abcdef0123456789abcdef
  severity_map:
    high: critical
    medium: error
```

## Resolve events

When an alert is closed, the sink sends a resolve event with the same `dedup_key`:

```yaml
name: oncall
type: pagerduty
config:
  routing_key: 0123456789abcdef0123456789abcdef
send_resolved: true
```

The resolve event holds only `routing_key`, `event_action: resolve` and `dedup_key`. Set
`send_resolved: false` on the sink to leave incidents open for a person to resolve.

## Customize per rule

A rule can set PagerDuty fields under `alert.sinks`, keyed by the sink name or by the type
`pagerduty`. Every value is a template.

```yaml
alert:
  sinks:
    pagerduty:
      summary: "{{ requestParameters.userName }}: access key created by another user"
      source: "{{ sourceIPAddress }}"
      component: iam
      group: aws-identity
      class: persistence
      custom_details:
        actor: "{{ userIdentity.arn }}"
        target_user: "{{ requestParameters.userName }}"
      links:
        - href: "https://example.com/wiki/iam/{{ requestParameters.userName }}"
          text: IAM notes for this user
```

| Key | PagerDuty field | Notes |
|---|---|---|
| `summary` | `payload.summary` | Replaces the title. Cut at 1,024 characters. |
| `source` | `payload.source` | Default: the sink's `source`, then `trailgrep`. |
| `severity` | `payload.severity` | One of `critical`, `error`, `warning`, `info`. Any other value is ignored. |
| `component`, `group`, `class` | `payload.component`, `payload.group`, `payload.class` | Default: the sink's own setting. |
| `custom_details` | `payload.custom_details` | Added to the default details. A key with the same name replaces the default. |
| `links` | `links` | Added after the default links. Each needs an `http` or `https` `href`. |
| `dedup_key` | `dedup_key` | Replaces the Trailgrep key. Use the same template for trigger and resolve. |
| `client`, `client_url` | `client`, `client_url` | Default: `Trailgrep` and the alert link. |
| `timestamp` | `payload.timestamp` | A time in RFC 3339 form or epoch seconds. |

The [alert formatting](../alert-formatting.md#customize-pagerduty-fields) page has a
worked example with the request it produces.

## Responses and retries

- PagerDuty answers `202` when it accepts an event.
- `429` and `5xx` responses are retried with backoff. A `429` waits for the `Retry-After`
  time when PagerDuty sends one.
- `400` means PagerDuty refused the event, for example because the routing key is wrong.
  It is not retried and does not count against the sink's circuit breaker.

## Limits

- The sink does not send `acknowledge` events.
- It does not attach images.
- A custom `dedup_key` that renders to different text for the trigger and the resolve
  leaves the incident open.
