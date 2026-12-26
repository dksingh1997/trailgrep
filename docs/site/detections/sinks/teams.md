---
title: Microsoft Teams sink
description: Post alerts to a Microsoft Teams channel as an adaptive card through a workflow webhook.
order: 50
---

# Microsoft Teams sink

The Teams sink posts each alert to a channel or chat as an adaptive card with the
severity, the alert fields and buttons that open the alert and the runbook. Use it when
your team triages alerts in Teams.

> **Note** Status: tested here only against Microsoft's documented workflow webhook and adaptive card request format, not against the live service. The setup steps in Teams were not run for this page.

## Set up

The sink posts to a workflow, which is the kind of webhook Teams supports today. The older
Office 365 connector webhooks use another body format and are not supported.

1. In Teams, open the **Workflows** app and create a workflow from the template that
   posts to a channel when a webhook request is received.
1. Choose the team and channel.
1. Copy the URL of the workflow's webhook trigger into `webhook_url`. The URL contains a
   signature, so treat it as a password.

## Configure the sink

```yaml
name: secops-teams
type: teams
config:
  webhook_url: https://prod-00.westus.logic.azure.com/workflows/00000000000000000000000000000000/triggers/manual/paths/invoke?api-version=2016-06-01&sig=EXAMPLE
```

See [Sinks](../sinks.md) for how to create a sink and for the options every sink shares.

## Fields

| Field | Type | Required | Secret | Description |
|---|---|---|---|---|
| `webhook_url` | url | yes | yes | URL of a workflow that starts with 'When a Teams webhook request is received'. |

## What is sent

This is the request for the sample alert on the
[alert formatting](../alert-formatting.md) page. The path and query of the URL are hidden
because they are the credential.

```text
POST https://prod-00.westus.logic.azure.com/[redacted]
Content-Type: application/json
User-Agent: trailgrep-sinks/1

{
  "attachments": [
    {
      "content": {
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "actions": [
          {
            "title": "View alert",
            "type": "Action.OpenUrl",
            "url": "https://trailgrep.example.com/alerts/d_01JFM3Z8Q4X7T2V9B6KDNRHW5C"
          },
          {
            "title": "Runbook",
            "type": "Action.OpenUrl",
            "url": "https://example.com/runbooks/iam-keys"
          }
        ],
        "body": [
          {
            "bleed": true,
            "items": [
              {
                "size": "Small",
                "spacing": "None",
                "text": "HIGH",
                "type": "TextBlock",
                "weight": "Bolder"
              },
              {
                "size": "Medium",
                "spacing": "Small",
                "text": "Access key created for deploy-bot by arn:aws:iam::111122223333:user/alice",
                "type": "TextBlock",
                "weight": "Bolder",
                "wrap": true
              }
            ],
            "style": "attention",
            "type": "Container"
          },
          {
            "text": "A principal created an access key for a different IAM user, a common persistence step.\n\n1 matching event in 5m for userIdentity.arn = arn:aws:iam::111122223333:user/alice.",
            "type": "TextBlock",
            "wrap": true
          },
          {
            "facts": [
              {"title": "Source IP", "value": "198.51.100.7"},
              {"title": "Severity", "value": "High"},
              {"title": "Rule", "value": "aws.iam.access-key-created-for-another-user"},
              {"title": "Events", "value": "1"},
              {"title": "Time", "value": "2026-12-20 10:05 UTC"}
            ],
            "type": "FactSet"
          }
        ],
        "msteams": {"width": "Full"},
        "type": "AdaptiveCard",
        "version": "1.4"
      },
      "contentType": "application/vnd.microsoft.card.adaptive",
      "contentUrl": null
    }
  ],
  "type": "message"
}
```

The body is a message with one attachment, an adaptive card of version 1.4:

- A colored container holds the severity and the alert title. The container style is
  `attention` for critical and high, `warning` for medium, `accent` for low and
  `emphasis` for info.
- A text block holds the alert body. It is cut at 6,000 characters.
- A fact set holds the alert fields (thirty at most), then the severity, the rule ID, the
  event count and the time.
- `Action.OpenUrl` buttons open the alert in Trailgrep, the runbook and the rule's `actions`
  links. The sink sends five at most.

## Customize per rule

```yaml
alert:
  sinks:
    teams:
      title: "New access key for {{ requestParameters.userName }}"
      body: |
        **{{ userIdentity.userName }}** created an access key for
        **{{ requestParameters.userName }}** from `{{ sourceIPAddress }}`.
      fields:
        - {label: Actor, value: "{{ userIdentity.arn }}"}
        - {label: Region, value: '{{ awsRegion | default("unknown") }}'}
```

The keys `title`, `body`, `fields`, `actions` and `runbook` replace the rule's own values
for this sink.

## Formatting and event data

Adaptive card text blocks understand a small part of Markdown. The sink writes the
Markdown from your template and puts a backslash in front of every Markdown character
that comes from an event, so event data is shown as written and cannot add a link or
formatting.

## Responses and retries

- A workflow answers `202` when it accepts the request. Any `2xx` counts as delivered.
- `429` and `5xx` responses are retried with backoff. Other `4xx` responses fail at once.
- A `202` says only that the workflow started. If the workflow itself fails later, Trailgrep
  does not see it. Check the workflow's run history when a card does not appear.

## Limits

- Teams has no notion of a resolved card, so resolve notifications are skipped for this
  sink.
- The sink has no setting for mentions. Add them in the workflow if you need them.
- How Teams renders the escaped text was not checked in a live tenant.
