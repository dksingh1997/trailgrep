---
title: Email sink
description: Send alerts by email through your SMTP server, as a message with a plain-text part and an HTML part.
order: 60
---

# Email sink

The email sink sends each alert through an SMTP server you choose. Each message has a
plain-text part and an HTML part with the same content. Use it for people who do not
follow a chat channel, or to feed a mailbox that another tool reads.

> **Note** Status: tested here only against the SMTP and MIME formats with a fake SMTP client, not against a live mail server.

## Set up

1. Get the host name and port of an SMTP server that accepts mail from Trailgrep. Port 587
   with STARTTLS is the usual choice.
1. Create a mailbox or an SMTP credential for Trailgrep, if the server needs a login.
1. Make sure the server allows the `from` address you plan to use. Many servers refuse a
   sender that does not match the login.

## Configure the sink

```yaml
name: secops-email
type: email
config:
  smtp_host: smtp.example.com
  smtp_port: 587
  from: Trailgrep <alerts@example.com>
  to: [secops@example.com]
  username: alerts@example.com
  password: example-password
```

See [Sinks](../sinks.md) for how to create a sink and for the options every sink shares.
A digest suits email well: set `digest_seconds` to group alerts into one message.

## Fields

| Field | Type | Required | Secret | Description |
|---|---|---|---|---|
| `smtp_host` | host | yes | no | SMTP server host name. |
| `smtp_port` | integer | no | no | SMTP server port. Default: `587`. |
| `from` | string | yes | no | Sender: an address, or a name followed by the address in angle brackets. |
| `to` | list | yes | no | Recipient addresses. |
| `cc` | list | no | no | Copy recipients. |
| `username` | string | no | no | SMTP user name, when the server needs a login. |
| `password` | secret | no | yes | SMTP password. |
| `security` | enum | no | no | starttls upgrades the connection, tls connects encrypted (port 465), none sends in the clear and needs allow_http on the sink. Default: `starttls`. One of: `starttls`, `tls`, `none`. |
| `subject_prefix` | string | no | no | Text put in front of every subject. Default: `[Trailgrep]`. |
| `reply_to` | string | no | no | Reply-To address. |

## Connection security

| `security` | What happens |
|---|---|
| `starttls` | Connects in the clear and upgrades with STARTTLS before anything else is sent. This is the default. Delivery fails if the server does not offer STARTTLS. |
| `tls` | Connects with TLS from the first byte. Port 465 is usual. |
| `none` | Sends unencrypted. Allowed only when the sink has `allow_http: true`, and never together with a login. |

The server's certificate is checked against `smtp_host` in both encrypted modes. A
certificate that does not verify fails the delivery and is not retried.

## What is sent

This is the message for the sample alert on the
[alert formatting](../alert-formatting.md) page: the headers and the plain-text part. The
HTML part has the same content with a severity color and is left out here.

```text
SMTP smtp://smtp.example.com:587
Date: Sun, 20 Dec 2026 10:05:00 GMT
Subject: [Trailgrep] [HIGH] Access key created for deploy-bot by arn:aws:iam::111122223333:user/alice
From: Trailgrep <alerts@example.com>
To: secops@example.com
Message-ID: <fd46fc03d1989ed91b1a4a59e26fa075@example.com>
X-Trailgrep-Event: alert.triggered
Auto-Submitted: auto-generated

Access key created for deploy-bot by arn:aws:iam::111122223333:user/alice

A principal created an access key for a different IAM user, a common persistence step.

1 matching event in 5m for userIdentity.arn = arn:aws:iam::111122223333:user/alice.

Severity: High
Rule: aws.iam.access-key-created-for-another-user
Events: 1
Time: 2026-12-20 10:05 UTC
Source IP: 198.51.100.7

View alert: https://trailgrep.example.com/alerts/d_01JFM3Z8Q4X7T2V9B6KDNRHW5C
Runbook: https://example.com/runbooks/iam-keys
```

- The subject is `subject_prefix`, the severity and the alert title. Line breaks are
  removed, so event data cannot add a header.
- `Message-ID` is derived from the alert, so a repeated delivery of the same alert has the
  same ID and mail systems can thread or drop it.
- `Auto-Submitted: auto-generated` tells mail servers not to answer with out-of-office
  replies.
- `X-Trailgrep-Event` is `alert.triggered`, `alert.test`, `alert.digest` or
  `alert.rate_limit_summary`. Use it in mailbox rules.
- In the HTML part every value is HTML-escaped. Event data cannot add markup, a link or a
  remote image.

## Customize per rule

```yaml
alert:
  sinks:
    email:
      subject: "Access key created for {{ requestParameters.userName }}"
      body: |
        **{{ userIdentity.userName }}** created an access key for
        **{{ requestParameters.userName }}** from `{{ sourceIPAddress }}`.

        Rotate or delete the key if this was not planned.
```

`subject` replaces the title in the subject line. The prefix and the severity stay. The
keys `title`, `body`, `fields`, `actions` and `runbook` replace the rule's own values for
this sink.

## Responses and retries

SMTP reply codes are read by their own rules, which differ from HTTP:

- A `2xx` reply means the server accepted the message.
- A `4xx` reply is temporary, for example `451` or `421`. It is retried with backoff.
- A `5xx` reply is final, for example `550` for an unknown recipient or `535` for a wrong
  password. It is not retried.
- A timeout or a dropped connection is retried.

Accepted by the server does not mean delivered to the inbox. Trailgrep does not see bounces.

## Limits

- At most 50 recipients across `to` and `cc`.
- No attachments, no `bcc`, no DKIM signing by Trailgrep. Let your SMTP server sign.
- Email has no notion of a resolved alert, so resolve notifications are skipped.
- Authentication is a user name and a password. OAuth for SMTP is not supported.
