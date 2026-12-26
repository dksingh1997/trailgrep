---
title: Opsgenie sink
description: Create and close Opsgenie alerts from Trailgrep alerts with the Opsgenie Alert API.
order: 70
---

# Opsgenie sink

The Opsgenie sink creates an Opsgenie alert when a detection rule alerts and closes it
when the alert is closed in Trailgrep. Repeats of one alert carry the same alias, so
Opsgenie counts them on the open alert instead of creating a new one. Use it when
Opsgenie decides who is on call.

> **Note** Status: tested here only against Opsgenie's documented Alert API request format, not against the live service. The setup steps in Opsgenie were not run for this page.

## Set up

1. In Opsgenie, add an **API** integration to the team that should receive alerts.
1. Allow the integration to create and close alerts.
1. Copy the integration's API key into `api_key`.
1. If your account is in the EU, set `region: eu`.

## Configure the sink

```yaml
name: oncall-opsgenie
type: opsgenie
config:
  api_key: 00000000-0000-0000-0000-000000000000
  responders: [secops]
min_severity: high
```

See [Sinks](../sinks.md) for how to create a sink and for the options every sink shares.

## Fields

| Field | Type | Required | Secret | Description |
|---|---|---|---|---|
| `api_key` | secret | yes | yes | API key of an API integration with create and close rights. |
| `region` | enum | no | no | Region of your Opsgenie account. Default: `us`. One of: `us`, `eu`. |
| `responders` | list | no | no | Team names to notify. |
| `priority_map` | map | no | no | Trailgrep severity to Opsgenie priority (P1 to P5). |
| `tags` | list | no | no | Tags added to every alert, besides the rule's tags. |
| `api_url` | url | no | no | API base URL. Overrides region. |

## What is sent

This is the request for the sample alert on the
[alert formatting](../alert-formatting.md) page. The `Authorization` header carries the
API key in the `GenieKey` scheme and is hidden here.

```text
POST https://api.opsgenie.com/v2/alerts
Content-Type: application/json
User-Agent: trailgrep-sinks/1
Authorization: [redacted]

{
  "alias": "aws.iam.access-key-created-for-another-user:977367eda7c4fae3",
  "description": "A principal created an access key for a different IAM user, a common persistence step.\n\n1 matching event in 5m for userIdentity.arn = arn:aws:iam::111122223333:user/alice.\nAlert: https://trailgrep.example.com/alerts/d_01JFM3Z8Q4X7T2V9B6KDNRHW5C\nRunbook: https://example.com/runbooks/iam-keys",
  "details": {
    "Source IP": "198.51.100.7",
    "alert_url": "https://trailgrep.example.com/alerts/d_01JFM3Z8Q4X7T2V9B6KDNRHW5C",
    "count": "1",
    "detection_id": "d_01JFM3Z8Q4X7T2V9B6KDNRHW5C",
    "group": "userIdentity.arn=arn:aws:iam::111122223333:user/alice",
    "rule_id": "aws.iam.access-key-created-for-another-user",
    "rule_name": "IAM access key created for another user",
    "runbook": "https://example.com/runbooks/iam-keys",
    "severity": "high",
    "tags": "attack.persistence, attack.t1098.001",
    "window_end": "2026-12-20T10:05:00.000Z",
    "window_start": "2026-12-20T10:00:00.000Z"
  },
  "entity": "aws.iam.access-key-created-for-another-user",
  "message": "Access key created for deploy-bot by arn:aws:iam::111122223333:user/alice",
  "priority": "P2",
  "responders": [{"name": "secops", "type": "team"}],
  "source": "Trailgrep",
  "tags": ["attack.persistence", "attack.t1098.001"]
}
```

- `alias` is the Trailgrep deduplication key: the rule ID, plus a hash of the group value
  when the rule has `group_by`.
- `message` is the alert title, cut at 130 characters, which is the most Opsgenie accepts.
- `description` is the alert body as plain text, followed by the alert and runbook links.
- `details` holds the alert fields and the rule, group, window and tags. Opsgenie detail
  values must be text, so lists and maps are flattened.
- `tags` are the rule's tags and the sink's `tags`, twenty at most.
- `responders` are teams. Each name in the list is sent with `type: team`.

## Priority mapping

| Trailgrep severity | Opsgenie priority |
|---|---|
| `critical` | `P1` |
| `high` | `P2` |
| `medium` | `P3` |
| `low` | `P4` |
| `info` | `P5` |

Change it for one sink with `priority_map`:

```yaml
name: oncall-opsgenie-strict
type: opsgenie
config:
  api_key: 00000000-0000-0000-0000-000000000000
  priority_map:
    high: P1
```

## Close on resolve

When the alert is closed in Trailgrep, the sink posts to
`/v2/alerts/<alias>/close?identifierType=alias`. Set `send_resolved: false` on the sink to
leave alerts open.

## Customize per rule

```yaml
alert:
  sinks:
    opsgenie:
      message: "Access key created for {{ requestParameters.userName }}"
      priority: P1
      entity: "{{ requestParameters.userName }}"
      responders: [identity-team]
```

| Key | Effect |
|---|---|
| `message` | Replaces the alert message. |
| `priority` | `P1` to `P5`. Any other value is ignored. |
| `entity` | Replaces the entity, which is the rule ID by default. |
| `responders` | Team names for this rule, instead of the sink's. |
| `alias` | Replaces the Trailgrep key. Use the same template for create and close. |
| `title`, `body`, `fields`, `actions`, `runbook` | Replace the rule's own values for this sink. |

## Responses and retries

- Opsgenie answers `202` when it queues the request. It processes the alert afterwards, so
  a `202` does not prove that the alert was created.
- `429` and `5xx` responses are retried with backoff. Other `4xx` responses fail at once.

## Limits

- Responders are teams only. Users, schedules and escalations are not supported as
  responders.
- The sink does not acknowledge alerts and does not add notes to an open alert.
