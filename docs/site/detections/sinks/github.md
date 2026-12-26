---
title: GitHub issue sink
description: Open a GitHub issue for each alert, with a Markdown body, labels and assignees.
order: 110
---

# GitHub issue sink

The GitHub issue sink opens one issue in a repository for each alert. Use it when your
team tracks security work in GitHub, or for alerts about the code and infrastructure that
live in a repository. Pair it with a digest or a rate limit if a noisy rule could
otherwise flood the repository.

> **Note** Status: tested here only against GitHub's documented REST API request format for creating an issue, not against the live service. The setup steps in GitHub were not run for this page.

## Set up

1. Choose a repository for alert issues. A private repository keeps alert details away
   from people who should not see them.
1. Create a fine-grained personal access token, or a GitHub App token, that is limited to
   that repository and has read and write access to issues.
1. Copy the token into `token`.

## Configure the sink

```yaml
name: security-issues
type: github
config:
  owner: example-org
  repo: security-alerts
  token: github_pat_EXAMPLE0000000000000000
  labels: [trailgrep]
```

See [Sinks](../sinks.md) for how to create a sink and for the options every sink shares.

## Fields

| Field | Type | Required | Secret | Description |
|---|---|---|---|---|
| `owner` | string | yes | no | User or organization that owns the repo. |
| `repo` | string | yes | no | Repository name. |
| `token` | secret | yes | yes | Fine-grained token with read and write access to issues on the repo. |
| `labels` | list | no | no | Labels to add. Labels that do not exist are created only if the token may do so. |
| `tags_as_labels` | boolean | no | no | Also add each rule tag as a label. Default: `false`. |
| `assignees` | list | no | no | User names to assign. |
| `api_url` | url | no | no | API base URL. For GitHub Enterprise Server: https://HOST/api/v3. Default: `https://api.github.com`. |

## What is sent

This is the request for the sample alert on the
[alert formatting](../alert-formatting.md) page. The `Authorization` header carries the
token and is hidden here.

```text
POST https://api.github.com/repos/example-org/security-alerts/issues
Content-Type: application/json
User-Agent: trailgrep-sinks/1
Authorization: [redacted]
Accept: application/vnd.github+json
X-GitHub-Api-Version: 2022-11-28

{
  "body": "A principal created an access key for a different IAM user, a common persistence step\\.\n\n1 matching event in 5m for `userIdentity.arn` = `arn:aws:iam::111122223333:user/alice`\\.\n\n| Field | Value |\n| --- | --- |\n| Severity | High |\n| Rule | aws\\.iam\\.access\\-key\\-created\\-for\\-another\\-user |\n| Events | 1 |\n| Time | 2026\\-12\\-20 10\\:05 UTC |\n| Source IP | 198\\.51\\.100\\.7 |\n\n[View alert in Trailgrep](https://trailgrep.example.com/alerts/d_01JFM3Z8Q4X7T2V9B6KDNRHW5C) | [Runbook](https://example.com/runbooks/iam-keys)",
  "labels": ["trailgrep"],
  "title": "[HIGH] Access key created for deploy-bot by arn:aws:iam::111122223333:user/alice"
}
```

- `title` is the alert title with the severity in front, cut at 256 characters.
- `body` is GitHub Markdown: the alert body, a table with the severity, rule, event count,
  time and alert fields, then links to the alert, the runbook and the rule's `actions`.
- `labels` are the sink's `labels`, and the rule's tags when `tags_as_labels` is on.
- `assignees` is sent when the sink sets it.

## Formatting and event data

The Markdown you write in a template is kept. Every Markdown character in a value that
comes from an event gets a backslash in front, which is why the rule ID and the address
in the body above contain backslashes. GitHub shows such text as written. This matters on
GitHub more than elsewhere, because Markdown there can do things:

- `@name` in event data does not mention or notify a user.
- `#12` in event data does not link to an issue.
- Event data cannot add a link, an image or HTML to the issue.

## Customize per rule

```yaml
alert:
  sinks:
    github:
      labels: [iam, needs-review]
      body: |
        **{{ userIdentity.userName }}** created an access key for
        **{{ requestParameters.userName }}** from `{{ sourceIPAddress }}`.

        - Confirm with the owner of the target user.
        - Follow the [runbook]({{ runbook }}).
```

| Key | Effect |
|---|---|
| `labels` | Replaces the sink's `labels` for this rule. |
| `title`, `body`, `fields`, `actions`, `runbook` | Replace the rule's own values for this sink. |

## Responses and retries

- GitHub answers `201` with the new issue. The delivery record keeps the start of that
  response.
- `429` and `5xx` responses are retried with backoff.
- GitHub also reports rate limits with `403`. A `403` that carries `Retry-After`, or
  `X-RateLimit-Remaining: 0`, is retried. With `Retry-After` the sink waits that long.
- Any other `403`, and `401`, `404`, `410` and `422`, fail at once. `404` usually means
  the token cannot see the repository. `410` means issues are turned off.

## Limits

- The sink opens issues. It does not comment on or close an issue, so resolve
  notifications are skipped for it.
- A repeat of an alert after the rule's `dedup` time opens a new issue.
- A label that does not exist is created by GitHub only when the token is allowed to.
- For GitHub Enterprise Server set `api_url` to `https://HOST/api/v3`. That path was not
  tested against a server.
