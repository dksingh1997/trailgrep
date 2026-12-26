---
title: "GitHub audit log"
description: "Connect GitHub audit log to Trailgrep as source type github:audit, check a sample event and its normalized fields, and start from three example queries."
order: 30
---

# GitHub audit log

GitHub enterprise and organization audit log events (`github:audit`).

Events of this source type are stored with `_type` set to `github:audit`. It is listed under Code in the [source catalog](index.md).

## How logs arrive

- **Connection** `s3`: log files land in object storage and Trailgrep reads them from the bucket. [Cloud storage](../storage/index.md) lists the stores you can connect.
- **Connection** `pull`: Trailgrep polls the vendor API on a schedule and keeps its place between polls.
- **Connection** `push`: the sender posts events to a Trailgrep receiver.
- **Default format** `jsonl`: one JSON object per line.
- **Compression** `auto`: gzip and zstd are recognized from the first bytes of the file; anything else is read as it is.
- **Event time**: the first of `@timestamp` and `created_at` that holds a time.
- **Default key pattern**: `/\d{4}/\d{2}/\d{2}/\d{2}/\d{2}/[^/]+\.json\.gz$`. Object keys that do not match are skipped.

## Set up

GitHub offers three ways to get the audit log out. Pick one.

**Pull (API).** Works for an enterprise or a single organization on GitHub Enterprise
Cloud.

1. Create a personal access token (classic) for an enterprise owner with the
   `read:audit_log` scope, or for an organization owner with `read:org` plus
   `read:audit_log`.
2. In Trailgrep add a pull source of type `github:audit`. Choose the scope (`enterprise` or
   `organization`), enter the slug and the token.
3. To see source IP addresses, turn on **Settings > Audit log > Source IP disclosure**
   for the enterprise or organization.

**Stream to S3.** Enterprise only.

1. In the enterprise settings open **Audit log > Log streaming** and add an Amazon S3
   stream that writes to your bucket.
2. In Trailgrep add an S3 source of type `github:audit` for that bucket and prefix.

**Stream to an HTTP receiver.** Enterprise only.

1. Create a push receiver of type `github:audit` in Trailgrep and copy its host and token.
2. In **Audit log > Log streaming** add a Splunk stream and enter the receiver's host,
   port 443 and the token. Trailgrep accepts the HTTP Event Collector format that GitHub
   sends.

> **Note** These steps were written from public documentation. They were not run against a live account or service.

## Sample event

One event as the source delivers it:

```json
{
  "@timestamp": 1797760905123,
  "_document_id": "Xb3kq1ExampleDocId0001",
  "action": "org.add_member",
  "actor": "alice-example",
  "actor_id": 1000001,
  "actor_ip": "198.51.100.24",
  "actor_is_bot": false,
  "actor_location": {
    "country_code": "IE"
  },
  "business": "example-enterprise",
  "business_id": 4242,
  "created_at": 1797760905123,
  "operation_type": "create",
  "org": "example-org",
  "org_id": 500001,
  "permission": "read",
  "user": "bob-example",
  "user_id": 1000002,
  "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
  "external_identity_nameid": "alice@example.com",
  "request_id": "A1B2:3C4D:5E6F70:8192A3:66B4C5D6"
}
```

Parsed, the event has these fields. The `ecs` fields are added to them:

```json
{
  "@timestamp": 1797760905123,
  "src_document_id": "Xb3kq1ExampleDocId0001",
  "action": "org.add_member",
  "actor": "alice-example",
  "actor_id": 1000001,
  "actor_ip": "198.51.100.24",
  "actor_is_bot": false,
  "actor_location": {
    "country_code": "IE"
  },
  "business": "example-enterprise",
  "business_id": 4242,
  "created_at": 1797760905123,
  "operation_type": "create",
  "org": "example-org",
  "org_id": 500001,
  "permission": "read",
  "user": "bob-example",
  "user_id": 1000002,
  "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
  "external_identity_nameid": "alice@example.com",
  "request_id": "A1B2:3C4D:5E6F70:8192A3:66B4C5D6"
}
```

## Normalized fields

The normalizer gives these `ecs` fields for the 3 sample events of this source type. A field is left out of an event when the source has no value for it.

| Field | Example values |
|---|---|
| `ecs.event.action` | `org.add_member`, `protected_branch.rejected_ref_update`, `git.clone` |
| `ecs.event.outcome` | `success`, `failure` |
| `ecs.event.provider` | `github` |
| `ecs.resource.name` | `example-org`, `example-org/payments-api`, `example-org/infrastructure` |
| `ecs.resource.type` | `organization`, `repository` |
| `ecs.source.geo.country_iso_code` | `IE`, `NL` |
| `ecs.source.ip` | `198.51.100.24`, `203.0.113.80` |
| `ecs.user.access_key.id` | `ZXhhbXBsZS1oYXNoZWQtdG9rZW4tbm90LXJlYWw=` |
| `ecs.user.email` | `alice@example.com` |
| `ecs.user.id` | `1000001`, `1000003`, `1000004` |
| `ecs.user.name` | `alice-example`, `deploy-bot-example`, `carol-example` |
| `ecs.user.target.name` | `bob-example` |
| `ecs.user_agent.original` | `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebK...`, `git/2.44.0`, `git/2.39.3 (Apple Git-146)` |

## Example queries

Count `org.add_member` events by `actor_ip`.

```query
_type=github:audit action=org.add_member | stats count() by actor_ip
```

Count failed events by `ecs.user.name`, most frequent first.

```query
_type=github:audit ecs.event.outcome=failure | stats count() by ecs.user.name | sort -count
```

See what one user did, counted by action.

```query
_type=github:audit ecs.user.name=carol-example | stats count() by ecs.event.action
```

> **Note** Each query was run over the sample events of this source type in memory when this page was generated, and returned rows. The queries were not run against a live index.

---

This page is generated from the source registry. To change it, edit the source type and run the command on the [catalog page](index.md).
