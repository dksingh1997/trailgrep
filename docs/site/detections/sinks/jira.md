---
title: Jira sink
description: Create a Jira Cloud issue for each alert, with a formatted description, labels and a priority taken from the severity.
order: 40
---

# Jira sink

The Jira sink creates one issue for each alert in a Jira Cloud project. Use it when alerts
are worked as tickets, or when you need a record of who handled an alert outside Trailgrep.
Pair it with a digest or a rate limit if a noisy rule could otherwise fill the project.

> **Note** Status: tested here only against Atlassian's documented Jira Cloud REST API v3 request format, not against the live service. The setup steps in Jira were not run for this page.

## Set up

1. Pick the Jira account that should be the reporter of the issues. A dedicated account
   keeps alert issues apart from a person's own work.
1. Create an API token for that account in its Atlassian account settings.
1. Give the account permission to create issues in the project.
1. Note the project key (for example `SEC`) and the name of the issue type to create.

## Configure the sink

```yaml
name: sec-jira
type: jira
config:
  base_url: https://example.atlassian.net
  project: SEC
  issue_type: Task
  email: alerts@example.com
  api_token: example-api-token
```

See [Sinks](../sinks.md) for how to create a sink and for the options every sink shares.

## Fields

| Field | Type | Required | Secret | Description |
|---|---|---|---|---|
| `base_url` | url | yes | no | Your Jira site, for example https://example.atlassian.net. |
| `project` | string | yes | no | Project key, for example SEC. |
| `issue_type` | string | no | no | Issue type name. Default: `Task`. |
| `email` | string | yes | no | Email address of the account that owns the API token. |
| `api_token` | secret | yes | yes | Atlassian API token. |
| `labels` | list | no | no | Labels added to every issue, besides the rule's tags. |
| `priority_map` | map | no | no | Trailgrep severity to Jira priority name. Default: Highest, High, Medium, Low, Lowest. |
| `set_priority` | boolean | no | no | Turn off when the project's issue type has no priority field. Default: `true`. |
| `components` | list | no | no | Component names to set. |

## What is sent

This is the request for the sample alert on the
[alert formatting](../alert-formatting.md) page. The `Authorization` header carries the
email and the API token as HTTP Basic credentials and is hidden here.

```text
POST https://example.atlassian.net/rest/api/3/issue
Content-Type: application/json
User-Agent: trailgrep-sinks/1
Authorization: [redacted]
Accept: application/json

{
  "fields": {
    "description": {
      "content": [
        {
          "content": [
            {
              "text": "A principal created an access key for a different IAM user, a common persistence step.",
              "type": "text"
            }
          ],
          "type": "paragraph"
        },
        {
          "content": [
            {"text": "1 matching event in 5m for ", "type": "text"},
            {"marks": [{"type": "code"}], "text": "userIdentity.arn", "type": "text"},
            {"text": " = ", "type": "text"},
            {
              "marks": [{"type": "code"}],
              "text": "arn:aws:iam::111122223333:user/alice",
              "type": "text"
            },
            {"text": ".", "type": "text"}
          ],
          "type": "paragraph"
        },
        {
          "content": [
            {
              "content": [
                {
                  "content": [
                    {"marks": [{"type": "strong"}], "text": "Severity: ", "type": "text"},
                    {"text": "High", "type": "text"}
                  ],
                  "type": "paragraph"
                }
              ],
              "type": "listItem"
            },
            {
              "content": [
                {
                  "content": [
                    {"marks": [{"type": "strong"}], "text": "Rule: ", "type": "text"},
                    {"text": "aws.iam.access-key-created-for-another-user", "type": "text"}
                  ],
                  "type": "paragraph"
                }
              ],
              "type": "listItem"
            },
            {
              "content": [
                {
                  "content": [
                    {"marks": [{"type": "strong"}], "text": "Events: ", "type": "text"},
                    {"text": "1", "type": "text"}
                  ],
                  "type": "paragraph"
                }
              ],
              "type": "listItem"
            },
            {
              "content": [
                {
                  "content": [
                    {"marks": [{"type": "strong"}], "text": "Time: ", "type": "text"},
                    {"text": "2026-12-20 10:05 UTC", "type": "text"}
                  ],
                  "type": "paragraph"
                }
              ],
              "type": "listItem"
            },
            {
              "content": [
                {
                  "content": [
                    {"marks": [{"type": "strong"}], "text": "Source IP: ", "type": "text"},
                    {"text": "198.51.100.7", "type": "text"}
                  ],
                  "type": "paragraph"
                }
              ],
              "type": "listItem"
            }
          ],
          "type": "bulletList"
        },
        {
          "content": [
            {
              "marks": [
                {
                  "attrs": {"href": "https://trailgrep.example.com/alerts/d_01JFM3Z8Q4X7T2V9B6KDNRHW5C"},
                  "type": "link"
                }
              ],
              "text": "View alert in Trailgrep",
              "type": "text"
            },
            {"text": " | ", "type": "text"},
            {
              "marks": [{"attrs": {"href": "https://example.com/runbooks/iam-keys"}, "type": "link"}],
              "text": "Runbook",
              "type": "text"
            }
          ],
          "type": "paragraph"
        }
      ],
      "type": "doc",
      "version": 1
    },
    "issuetype": {"name": "Task"},
    "labels": ["trailgrep", "severity-high", "attack.persistence", "attack.t1098.001"],
    "priority": {"name": "High"},
    "project": {"key": "SEC"},
    "summary": "[HIGH] Access key created for deploy-bot by arn:aws:iam::111122223333:user/alice"
  }
}
```

- `summary` is the alert title with the severity in front, cut at 255 characters.
- `description` is an Atlassian Document Format document. It holds the alert body, then a
  bullet list with the severity, rule, event count, time and alert fields, then the links
  to the alert, the runbook and the rule's `actions`.
- `labels` are `trailgrep`, `severity-<severity>`, the rule's tags and the sink's `labels`.
  Jira labels cannot contain spaces, so a space becomes `-`.
- `priority` comes from the severity.

## Priority mapping

| Trailgrep severity | Jira priority |
|---|---|
| `critical` | `Highest` |
| `high` | `High` |
| `medium` | `Medium` |
| `low` | `Low` |
| `info` | `Lowest` |

Jira sites can rename priorities. Set `priority_map` to the names your site uses, or set
`set_priority: false` when the issue type has no priority field.

```yaml
name: sec-jira-custom
type: jira
config:
  base_url: https://example.atlassian.net
  project: SEC
  email: alerts@example.com
  api_token: example-api-token
  priority_map:
    critical: Blocker
    high: Critical
  labels: [detection]
  components: [Cloud]
```

## Customize per rule

```yaml
alert:
  sinks:
    jira:
      summary: "Review access key for {{ requestParameters.userName }}"
      issue_type: Bug
      priority: Highest
      labels: [iam, key-rotation]
      components: [Identity]
      body: |
        **{{ userIdentity.userName }}** created an access key for
        **{{ requestParameters.userName }}**.

        - Source address: `{{ sourceIPAddress }}`
        - Follow the [runbook]({{ runbook }}) before you close this issue.
```

| Key | Effect |
|---|---|
| `summary` | Replaces the issue summary. |
| `issue_type` | Issue type name for this rule. |
| `priority` | Priority name for this rule. |
| `labels` | Replaces the default labels. The sink's own `labels` are still added. |
| `components` | Component names for this rule. |
| `title`, `body`, `fields`, `actions`, `runbook` | Replace the rule's own values for this sink. |

## Formatting and event data

The description is built as a document tree, not as text. The Markdown you write in a
template (`**bold**`, `_italic_`, `` `code` ``, links and `- ` bullets) becomes formatted
nodes. A value from an event always becomes a plain text node, so event data cannot add a
link, a mention or a heading to the issue.

## Responses and retries

- Jira answers `201` with the key of the new issue. The delivery record keeps the start of
  that response.
- `429` and `5xx` responses are retried. A `429` waits for the `Retry-After` time.
- `400` means Jira refused a field, for example an unknown issue type or priority name.
  `401` and `403` mean the token or the permission is wrong. These are not retried.

## Limits

- The sink creates issues. It does not comment on, transition or close an issue, so
  resolve notifications are skipped for it.
- A repeat of an alert after the rule's `dedup` time creates a new issue.
- It targets Jira Cloud. Jira Data Center uses a different API version and was not
  considered.
- Custom fields other than the ones in the table are not set.
