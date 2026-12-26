---
title: Slack sink
description: Send alerts to a Slack channel as a Block Kit message, through an incoming webhook or a bot token.
order: 10
---

# Slack sink

The Slack sink posts each alert to a channel as one message with a severity color, the
alert fields and buttons that open the alert and the runbook. Use it when people triage
alerts in a channel. Use [PagerDuty](pagerduty.md) or [Opsgenie](opsgenie.md) as well when
somebody has to be paged.

> **Note** Status: tested here only against Slack's documented request format, not against the live service. The setup steps in Slack were not run for this page.

## Set up

Choose one of the two ways to post.

An incoming webhook is the shortest path and posts to one fixed channel:

1. In Slack, create an app for your workspace and turn on **Incoming Webhooks**.
1. Add a webhook to the channel that should receive alerts.
1. Copy the webhook URL into `webhook_url`. Treat the URL as a password: anyone who has it
   can post to the channel.

A bot token lets one sink post to a channel you name, and lets a rule pick another channel:

1. Create an app, give it the `chat:write` bot scope and install it.
1. Invite the app to every channel it should post to.
1. Copy the bot token (it starts with `xoxb-`) into `bot_token` and set `channel`.

## Configure the sink

```yaml
name: secops-slack
type: slack
config:
  webhook_url: https://hooks.slack.com/services/T0000/B0000/XXXXXXXXXXXXXXXX
min_severity: medium
```

The bot token form names the channel and can mention people for the most severe alerts:

```yaml
name: secops-slack-bot
type: slack
config:
  bot_token: xoxb-EXAMPLE-TOKEN
  channel: C0123456789
  mention: [here]
  mention_min_severity: critical
```

See [Sinks](../sinks.md) for how to create a sink and for the options every sink shares,
such as `min_severity`, digests and rate limits.

## Fields

| Field | Type | Required | Secret | Description |
|---|---|---|---|---|
| `webhook_url` | url | no | yes | Incoming webhook URL. Use this or bot_token with channel. |
| `bot_token` | secret | no | yes | Bot token (xoxb-...) with the chat:write scope. Needs channel. |
| `channel` | string | no | no | Channel ID such as C0123456789, or #name. Required with bot_token. |
| `mention` | list | no | no | Who to notify: here, channel, everyone, a user ID (U...) or a user group ID (S...). |
| `mention_min_severity` | enum | no | no | Mention only for alerts at or above this severity. Default: `critical`. One of: `info`, `low`, `medium`, `high`, `critical`. |
| `api_url` | url | no | no | chat.postMessage endpoint. Change only for a Slack-compatible server. Default: `https://slack.com/api/chat.postMessage`. |

Set either `webhook_url` or `bot_token` with `channel`, not both.

## What is sent

This is the request for the sample alert on the [alert formatting](../alert-formatting.md)
page, with the first sink above. The webhook path is hidden because it is the credential.

```text
POST https://slack.com/[redacted]
Content-Type: application/json; charset=utf-8
User-Agent: trailgrep-sinks/1
Authorization: [redacted]

{
  "attachments": [
    {
      "blocks": [
        {
          "text": {
            "text": "A principal created an access key for a different IAM user, a common persistence step.\n\n1 matching event in 5m for `userIdentity.arn` = `arn:aws:iam::111122223333:user/alice`.",
            "type": "mrkdwn"
          },
          "type": "section"
        },
        {"fields": [{"text": "*Source IP*\n198.51.100.7", "type": "mrkdwn"}], "type": "section"},
        {
          "elements": [
            {
              "text": "Severity: High  |  Rule: aws.iam.access-key-created-for-another-user  |  Events: 1  |  2026-12-20 10:05 UTC",
              "type": "mrkdwn"
            }
          ],
          "type": "context"
        },
        {
          "elements": [
            {
              "action_id": "trailgrep_link_0",
              "text": {"emoji": false, "text": "View alert", "type": "plain_text"},
              "type": "button",
              "url": "https://trailgrep.example.com/alerts/d_01JFM3Z8Q4X7T2V9B6KDNRHW5C"
            },
            {
              "action_id": "trailgrep_link_1",
              "text": {"emoji": false, "text": "Runbook", "type": "plain_text"},
              "type": "button",
              "url": "https://example.com/runbooks/iam-keys"
            }
          ],
          "type": "actions"
        }
      ],
      "color": "#E8590C",
      "fallback": "[HIGH] Access key created for deploy-bot by arn:aws:iam::111122223333:user/alice"
    }
  ],
  "channel": "C0123456789",
  "text": "*Access key created for deploy-bot by arn:aws:iam::111122223333:user/alice*",
  "unfurl_links": false,
  "unfurl_media": false
}
```

The message has these parts:

- `text` is the alert title in bold. Slack uses it for notifications. Mentions go in front
  of it.
- The attachment `color` is the severity color: info `#5B6B7B`, low `#2F80ED`, medium
  `#E2A400`, high `#E8590C`, critical `#C92A2A`.
- The first section is the alert body. It is cut at 2,900 characters.
- The next sections hold the alert fields, ten to a section and thirty at most.
- The context line shows the severity, the rule ID, the event count and the time.
- The buttons open the alert in Trailgrep, the runbook and any `actions` links of the rule.
  The sink sends five at most.

With a bot token the same body goes to `https://slack.com/api/chat.postMessage` with a
`channel` key and an `Authorization: Bearer` header.

## Customize per rule

A rule can change what this sink shows without changing other sinks. Put the override
under `alert.sinks`, keyed by the sink name or by the type `slack`.

```yaml
alert:
  title: "Access key created for {{ requestParameters.userName }}"
  sinks:
    slack:
      title: "New key for {{ requestParameters.userName }} ({{ severity | upper }})"
      body: |
        **{{ userIdentity.userName }}** created an access key for
        **{{ requestParameters.userName }}** from `{{ sourceIPAddress }}`.
      mention: [here]
      channel: C0123456789
```

| Key | Effect |
|---|---|
| `title`, `body`, `fields`, `actions`, `runbook` | Replace the rule's own values for this sink. |
| `mention` | Adds to the sink's `mention` list. Mentions are sent only at or above `mention_min_severity`. |
| `channel` | Posts to another channel. Bot token only. An invalid channel falls back to the sink's channel. |

## Mentions and event data

Only the sink's `mention` setting and a rule's `mention` override can notify people.
Text that comes from an event is escaped before it is sent, so a field that contains
`<!channel>`, `@here`, `<https://example.com|click>` or `*bold*` is shown as plain text and
notifies nobody. The [alert formatting](../alert-formatting.md) page explains the escaping.

## Responses and retries

- The webhook answers with an HTTP status. `chat.postMessage` answers `200` even when it
  refuses a message, so the sink also reads `ok` in the response body.
- `ratelimited`, `internal_error`, `fatal_error`, `service_unavailable` and
  `request_timeout` are retried. Other errors, such as `channel_not_found` or
  `invalid_auth`, fail at once.
- A `429` response is retried after the `Retry-After` time that Slack sends.

## Limits

- Slack has no notion of a resolved message, so resolve notifications are skipped for
  this sink.
- The sink posts new messages only. It does not thread, update or delete messages.
- Slack turns a bare URL into a link on its own. A URL inside event data can therefore be
  clickable, but it always shows its real address and never a label chosen by the event.
- How Slack renders the escaped text was not checked in a live workspace.
