---
title: Connect your first source
description: Index AWS CloudTrail logs from an S3 bucket, then add a source that Trailgrep pulls from a vendor API.
order: 40
---

# Connect your first source

A source is one kind of log that Trailgrep knows how to read: where it comes from, how it
is parsed, and which fields are normalized. This page connects two. First AWS
CloudTrail, read from an S3 bucket, because nearly every AWS account has it. Then the
Okta System Log, as an example of a source that Trailgrep pulls from a vendor API on a
schedule.

> **Note** Status on 24 December 2026. The `trailgrep` commands on this page were parsed
> with the real argument parser and were not run for this page: reading a real S3
> bucket and a real Okta organization was not possible. What was checked: the
> CloudTrail parser and the Okta collector
> have unit tests that run against sample events and a fake transport, and every query
> on this page parses and matches the CloudTrail sample events it is meant to match.

## Before you start

- Trailgrep is installed and the server is running, by any of the paths in
  [Getting started](index.md). Trailgrep's built-in engine (`chunk`), the default, is part
  of the server. On a path that runs a Quickwit node, the node is running too.
- For CloudTrail from S3: the role or credentials that Trailgrep runs with can read the
  log bucket. [AWS setup](aws-setup.md) creates such a role.

Two commands show what Trailgrep knows about a source type before you connect it:

```bash
trailgrep sources list
trailgrep sources show aws:cloudtrail
```

`trailgrep sources show` prints the setup notes for the source: what to switch on at the
vendor, and which permissions are needed.

## Part 1: AWS CloudTrail from S3

### What you need on the AWS side

1. A trail that delivers to an S3 bucket. In the AWS console open CloudTrail, then
   Trails, and create a trail that covers all regions. Use an organization trail if the
   account belongs to AWS Organizations, so that every member account lands in one
   bucket. Management events are enough to start.
2. Read access for Trailgrep: `s3:ListBucket` and `s3:GetObject` on that bucket, and
   `kms:Decrypt` on the key if the trail encrypts with KMS.

CloudTrail writes gzip files under a fixed layout. Trailgrep recognizes it and skips the
digest and Insights files that sit beside the logs:

```text
AWSLogs/111122223333/CloudTrail/us-east-1/2026/12/23/111122223333_CloudTrail_us-east-1_20261223T1005Z_example.json.gz
```

For an organization trail there is one more folder, the organization id, after
`AWSLogs/`.

### Check that the bucket is readable

Run this on the machine where Trailgrep runs, so that it uses the same credentials:

```bash
aws s3 ls s3://example-cloudtrail-logs/AWSLogs/
```

It should list one folder per account. If it is refused, see
[AWS troubleshooting](aws-troubleshooting.md).

### Create an index and ingest one day

Start small. Ingest one day of one region, so that a mistake costs seconds:

```bash
trailgrep index create cloudtrail
trailgrep ingest s3://example-cloudtrail-logs/AWSLogs/111122223333/CloudTrail/us-east-1/2026/12/23/ \
  --source aws:cloudtrail --index cloudtrail
```

An index name uses lowercase letters, digits and hyphens and starts with a letter.
`--source` names the source type, and `--index` the index the events go to.

Then look at what arrived:

```bash
trailgrep index describe cloudtrail
trailgrep query '_index=cloudtrail | count' --start -7d
```

The query is:

```query
_index=cloudtrail | count
```

The time range is not part of the query text. `--start -7d` searches the last seven
days of event time, which matters here because the events are as old as the files.

### Ingest everything and keep following

When one day looks right, point at the whole prefix and add `--watch` to keep indexing
files as they arrive:

```bash
trailgrep ingest s3://example-cloudtrail-logs/AWSLogs/ \
  --source aws:cloudtrail --index cloudtrail --watch --workers 4
```

Ingest is idempotent per object: Trailgrep records the key and ETag of every file it has
read, so reading a prefix twice does not index its events twice. CloudTrail delivers a
file about every five minutes, so expect new events within minutes, not seconds, of
the API call they describe.

> **Note** `--watch` lists the prefix again every 10 seconds and ingests the files it
> has not read yet. Change the pause with `--interval`. It does not read the SQS queue
> for object-created notifications that the deployment templates create; a connection
> whose storage account has a `queue_url` does, see
> [Connections](../ingestion/connections.md). On a prefix with very many objects each
> listing takes time and costs list requests.

### In the web app

The web app has a guided flow for the same thing. Open **Sources**, find AWS
CloudTrail in the catalog, and follow four steps:

1. **Choose.** Shows what the source is, the permissions it needs and the setup time.
2. **Authorize.** Pick a linked storage account or link one. For a bucket in another
   account, enter the role ARN and the external id from
   [AWS setup](aws-setup.md). "Check access" reads the bucket and reports each
   permission as pass or fail.
3. **Preview.** Trailgrep scans the bucket, proposes the prefix and the source type, and
   shows sample events as raw, parsed and normalized.
4. **Go live.** Choose the index, the retention, and whether to backfill history.

This flow is defined in the product spec. It was not exercised for this page.

### Load history

To index files that were written before you connected the source, start a backfill
for the index rule that the connection created:

```bash
trailgrep backfill start --rule ir_example --from -30d --to now
trailgrep backfill status
```

Replace `ir_example` with the id of your index rule. A backfill scans first and
ingests second, and can be cancelled.

### First CloudTrail queries

The ten most frequent API calls:

```query
_type=aws:cloudtrail | top 10 eventName
```

Calls that failed, by principal and error:

```query
_type=aws:cloudtrail errorCode:*
| stats count() as failures by userIdentity.arn, errorCode
| sort -failures
| head 20
```

Everything one address did, using the normalized field that every source fills in:

```query
ecs.source.ip=198.51.100.24
```

## Part 2: a source pulled from an API

Many products do not write logs to a bucket. They offer an API, and Trailgrep calls it on
a schedule, keeps its place between calls and stores what it read. The Okta System Log
is the example here; other pull sources follow the same steps with different fields.

> **Note** The Okta collector was written from Okta's public API reference and tested
> only against a fake transport. It has not been run against a live Okta organization.

### What you need on the Okta side

1. Sign in to the Okta admin console. The System Log can be read with the read-only
   admin role, so use a dedicated service user that holds only that role.
2. Go to Security, then API, then Tokens, and create a token. Copy it once; Okta does
   not show it again. The token has the permissions of the user who created it.

### Connect it

```bash
trailgrep sources show okta:system
```

In the web app, open **Sources**, find Okta System Log and follow the same four steps.
The Authorize step asks for two values:

| Field | Value |
|---|---|
| Okta domain | For example `example.okta.com`, without `https://` |
| API token | The token from the step above. It is stored encrypted and never shown again |

"Test connection" makes one real read call and shows Okta's answer. After Go live, the
server polls the System Log every few minutes. The first poll reads the last 24 hours.

To run the collectors once by hand, for example right after you connect a source:

```bash
trailgrep collect run
```

### Check that events arrive

```query
_type=okta:system | top 10 eventType
```

Okta limits how often the log endpoint may be called per organization. If other tools
read the same log, Trailgrep waits when the limit is reached, and events arrive later.

## What to connect next

`trailgrep sources list` shows every built-in source type with the way it connects: from
object storage, pulled from an API, or pushed to Trailgrep over HTTP. For logs in a format
that has no built-in source, use the custom JSON, CSV and text source types.

## Next

[Validate your install](validate.md): check that events arrive, run more queries,
enable starter rules and send a test alert.
