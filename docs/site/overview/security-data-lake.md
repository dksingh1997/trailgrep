---
title: Security data lake
description: Know what Trailgrep keeps in object storage, in the index and in the metadata store, how a source joins the lake, and how to rebuild an index from the files.
order: 1
---

# Security data lake

Trailgrep is a data lake for security events. Every log is kept as an ordinary file in
object storage, and a search index is built beside the files. Search, detections,
alerts and cases work on the index. The files stay the source of truth: an index can
be deleted and built again from them.

Read this page when you decide where your logs should live, when you plan a backup, or
when someone asks how to get the data out again.

## The shortest example

A folder that is laid out like a CloudTrail bucket is the lake. One command indexes
what is in it:

```bash
trailgrep ingest ./lake --source aws:cloudtrail --index cloud
```

```text
Created the index cloud.
Ingested 1 file, 2 events (2.4 KB) into cloud in 0.0 s.
```

The file is still in the folder, unchanged. The index `cloud` is a second copy of its
events, and it is what a query reads:

```query
_index=cloud | stats count() as events by _type, eventName
```

Run with `trailgrep query` and `--start all`, it prints this table, followed by one
line of counts and timings:

```text
_TYPE           EVENTNAME        EVENTS
aws:cloudtrail  CreateAccessKey  1
aws:cloudtrail  DeleteBucket     1
```

> **Note** The commands on this page ran against Trailgrep's code with a local folder
> as the bucket and the in-memory search engine that the tests use. The folder held one
> gzip file with two sample CloudTrail records. No cloud bucket and no search engine
> node was contacted. Ids in the examples are from those runs.

## The model

```text
 sources in        files that a cloud service       API pulls, HTTP and syslog
                   or a vendor delivers             senders, Kafka and Kinesis
                                │                                │
                                │ stay where they are            │ written by Trailgrep
                                ▼                                ▼
 the lake          raw logs, as the source wrote    landed objects: gzip JSON
 (object storage)  them, in your bucket             lines under collect/
                                │                                │
                                └───────────────┬────────────────┘
                                                │ index rules read the objects
                                                ▼
 the index         events in the search engine: Trailgrep's built-in engine by
                   default, Quickwit by a setting
                                                │
                                                ▼
 search, detect,   one query language, detection rules, alerts, cases, dashboards,
 respond           playbooks, REST API, command line, MCP server

 beside the lake   the metadata store: SQLite files in the data directory
```

1. **Sources in.** A source type says how one kind of log is parsed, where its time is
   and which normalized fields it fills. On 25 December 2026 the code registers 81
   source types, three of them for your own JSON, CSV and text logs, and 32 pull
   collectors for vendor APIs. [Source types](../ingestion/sources/index.md) has a page
   for each.
2. **The lake.** It holds two kinds of objects. Raw logs are the files a source
   delivers to your bucket; Trailgrep reads them and never writes, moves or deletes
   them. Landed objects are written by Trailgrep: an event that arrives by API
   pull, by push or from a stream is stored as a line of a gzip file before it is
   indexed. Together they are what the [glossary](glossary.md) calls the collect
   buffer.
3. **The index.** An index rule reads objects, and ingest parses, normalizes and
   timestamps each record and sends it to the search engine. The engine is a setting.
   With Trailgrep's built-in engine (`chunk`), the default, the index is a set of files,
   in a folder on the server's disk or in a bucket, that came to 3 to 11% of the raw
   logs on four public data sets; see [The chunk engine](../operations/chunk-engine.md).
   With Quickwit the index is itself a set of files in a folder or a bucket you point
   the engine at. See [Search engines](../operations/search-engines.md).
4. **Search, detect, respond.** One [query language](../query/index.md) reads every
   index. [Detection rules](../detections/index.md) are matched while events are
   ingested. [Alerts and cases](../triage/index.md),
   [dashboards](../dashboards/index.md) and [playbooks](../respond/index.md) build on
   them. The [REST API](../api/index.md), the [command line](../cli/index.md) and the
   [MCP server](../ai/index.md) reach all of it, limited by
   [roles](../admin/roles-and-permissions.md).

The path of one log line through these steps, with the component that does each, is
in [How it works](how-it-works.md).

## What is stored where

| What | Where | Format | Who writes and removes it |
|---|---|---|---|
| Raw logs | The bucket or folder the source delivers to: Amazon S3 or a store that speaks its protocol, Google Cloud Storage, Azure Blob Storage, or a local folder | Whatever the source writes. Trailgrep reads JSON lines, JSON arrays, concatenated JSON, CloudTrail files, CSV, text and Parquet, plain or compressed with gzip or zstd | The source writes them. Trailgrep only reads. Removing them is yours to decide, with a lifecycle rule on the bucket |
| Landed objects | The object store of the deployment, named by the setting `objstore_url`, under `collect/<collect rule id>/<source type>/<yyyy>/<mm>/<dd>/<hh>/` | Gzip, one JSON object per line, in files that end in `.ndjson.gz` | Trailgrep writes them and keeps them forever by default. With the setting `landed_retention_days` it deletes the ones that are older than that many days |
| The index | The search engine's storage | The engine's own format. It holds a full copy of every indexed event, with the fields that ingest adds | The engine. An index's retention, its legal hold and the deletion of matching events apply to the index only. See [Retention and deletion](../operations/retention-and-deletion.md) |
| Metadata | SQLite files in the data directory. `trailgrep.db` holds rules, alerts, cases, users and roles. `connections.db` records which objects were read, collector cursors and backfill progress | SQLite | Trailgrep. Back them up with `trailgrep backup`; see [Backup and restore](../operations/backup-and-restore.md) |
| Trailgrep's own records | The built-in indexes `_audit`, `_usage` and `_detections` | Index only | Trailgrep. They have no object in the lake. See [Built-in indexes](../system-indexes/index.md) |

Reading zstd needs the optional `zstandard` package and reading Parquet needs the
optional `pyarrow` package. [Formats and compression](../ingestion/formats.md) has the
details.

## Where landed objects are kept

By default the object store of the deployment is the folder `objects` inside the data
directory, on the server's own disk. It is not a bucket until you make it one. This is
the row for the setting in the output of `trailgrep --data-dir /srv/data config show`:

```text
SETTING                          VALUE                                FROM
objstore_url                     file:///srv/data/objects             default
```

Point the setting at a bucket to keep landed objects in the lake with the raw logs:

```bash
export TRAILGREP_OBJSTORE_URL=s3://example-security-lake/collected
trailgrep --data-dir /srv/data config show
```

```text
SETTING                          VALUE                                 FROM
objstore_url                     s3://example-security-lake/collected  TRAILGREP_OBJSTORE_URL
```

The value starts with `file://`, `s3://`, `gs://` or `az://`. Credentials do not belong
in it; they come from the environment. [Cloud storage](../ingestion/storage/index.md)
lists the variables for each store, and
[Server configuration](../operations/configuration.md) has the setting itself.

> **Note** `config show` prints the settings and contacts nothing. The S3, Google
> Cloud Storage and Azure clients have never contacted the real services; see
> "Limits" below.

For events that came from an API pull, a push or a stream, the landed objects are
the only raw copy. A vendor may no longer serve last month's events, and a sender does
not send twice.

Landed objects are kept forever unless you say otherwise. The setting
`landed_retention_days` (`TRAILGREP_LANDED_RETENTION_DAYS`, default `0`) makes Trailgrep
delete the ones that are older than that many days. It never deletes a raw log in the
bucket of a connection, and an event stays in the index after its landed object is
gone. In a run against the server code with the setting at `1`, the object of a push
connection was gone three days later and its event was still found.
[Server configuration](../operations/configuration.md) has the setting.

## How a source joins the lake

A source joins through a [connection](../ingestion/connections.md). The connection's
method says how the logs arrive and decides where their objects are.

| The source | Method | What Trailgrep sets up | Its objects in the lake |
|---|---|---|---|
| Writes files to a bucket or a folder | `s3` | A storage account and an index rule over a prefix. See [Cloud storage](../ingestion/storage/index.md) | The raw logs, where they already are |
| Has an API to poll | `pull` | A pull collector with a cursor, and an index rule. See [API pull collectors](../ingestion/api-pull.md) | Landed objects |
| Sends over HTTP or syslog | `push` | A receiver with a token, and an index rule. Senders use JSON over HTTP, Splunk HEC, OpenTelemetry logs, the Elastic bulk API or syslog. See [HTTP push](../ingestion/http-push.md) and [Forwarders](../ingestion/forwarders/index.md) | Landed objects |
| Is a Kafka topic or a Kinesis stream | `stream` | A stream reader with a checkpoint, and an index rule. See [Streams](../ingestion/streams/index.md) | Landed objects |

Prefer the vendor's own delivery to a bucket, or an open-source collector you already
run, over a built-in pull.
[Open-source collectors](../ingestion/open-source-collectors.md) says why and has a
recipe per source type.

This request connects the folder from the first example as a bucket:

```text
POST /v1/connections
```

```json
{
  "source_type": "aws:cloudtrail",
  "method": "s3",
  "name": "Production CloudTrail",
  "storage_account": {"type": "local", "path": "/srv/lake"},
  "prefix": "AWSLogs/"
}
```

The answer, shortened:

```json
{
  "id": "con_01makqwh80gmdmqjt8af9ma35t",
  "name": "Production CloudTrail",
  "source_type": "aws:cloudtrail",
  "method": "s3",
  "status": "waiting",
  "index": "aws-cloudtrail",
  "storage_account_id": "sa_01makqwh801gc7p2tzz5dmqk6g",
  "index_rule_id": "ir_01makqwh80n8kdds9f8ftgs61z"
}
```

Every source ends in an index that the same query language reads, so one query can
cross sources:

```query
203.0.113.80 | stats count() as events by _index, _type
```

## What another tool finds in the lake

The objects are ordinary files. Any program that can list a bucket and read gzip can
read them without Trailgrep.

A raw log is exactly what the source wrote. Trailgrep adds nothing to it.

A landed object holds the records as they were received and decoded. Two events
posted to a push connection of the source type `custom:json` produced this object in
the object store:

```text
collect/<collect rule id>/custom_json/2026/12/24/10/33e93209-98ae-413d-b958-f2ed5284cc43.ndjson.gz
```

Unpacked, it holds the two events as they were sent:

```text
{"timestamp":"2026-12-20T10:00:01Z","user":"alice@example.com","action":"sign-in","src_ip":"203.0.113.10"}
{"timestamp":"2026-12-20T10:00:09Z","user":"bob@example.com","action":"export","src_ip":"203.0.113.20"}
```

The folders after the source type are the hour the events arrived, in UTC, not the
time inside the events. The object was still there after its events were indexed.

What is not in the files:

- **The reserved fields.** `_time`, `_type`, `_id`, `_file`, `_ingest_time` and `_all`
  are added during ingest and exist only in the index.
- **The normalized fields.** The `ecs` object is filled during ingest and exists only
  in the index. It is a small set of fields named after the Elastic Common Schema, not
  the whole schema, and there is no OCSF mapping. [Data model](data-model.md) lists the
  fields.
- **Anything a transform step did.** Renamed, redacted and enriched values are in the
  index. The files hold the records from before the steps ran.

## Rebuild an index from the lake

An index is a copy, so you can build another one from the same files: with another
index profile, after you changed a transform step, or after the index was lost.

On one machine, name a new index. The command keeps its record of finished files per
path, index and source type, so a new index name reads every file again:

```bash
trailgrep ingest ./lake --source aws:cloudtrail --index cloud-full --profile full
```

```text
Created the index cloud-full.
Ingested 1 file, 2 events (2.4 KB) into cloud-full in 0.0 s.
```

On a server with connections, a backfill skips every object its index rule has
finished. A new index rule has its own record, so the steps are a new index, a new
index rule for the same prefix, and a backfill of that rule:

```bash
trailgrep index create cloud-v2 --profile full
```

```text
POST /v1/index-rules
```

```json
{
  "name": "CloudTrail, read again",
  "storage_account_id": "sa_01makqwh801gc7p2tzz5dmqk6g",
  "index": "cloud-v2",
  "source_type": "aws:cloudtrail",
  "prefix": "AWSLogs/"
}
```

```bash
trailgrep backfill start --rule ir_01makqwh8031fk97w75zdvx8ys
trailgrep backfill status bf_01makqwh80rhfzzy7hdsafc9p8
```

A running server picks the backfill up. With no server on the data directory,
`trailgrep collect run` runs it, which is how it ran here. The status then reads,
shortened:

```text
status      done
index       cloud-v2
done        100%
objects     1 done, 0 failed, 1 in all
events      2
```

Both indexes then hold the same two events, with the same ids:

```query
_index=cloud-v2 | stats count() as events, dc(_id) as ids
```

Point your queries at the new index and delete the old one when you are done.
[Backfill](../ingestion/backfill.md) covers estimates and time ranges, and
[Replay and exactly-once](../ingestion/replay.md) explains why the ids are the same.

Three related cases:

- **The index was lost and the metadata survived.** The index rule still records every
  object as finished, so delete the rule, create it again and backfill.
  [Backup and restore](../operations/backup-and-restore.md) has the steps.
- **Landed objects.** They are files like any other. With the object store in a
  local folder, `trailgrep ingest` read the folder of one push connection of the source
  type `custom:json` into a new index. Through the API an index rule needs a storage
  account, so you first add the object store as one. That path was not tried for this
  page.
- **Another search engine.** `trailgrep engine move` copies the indexes to the other
  engine and compares the counts and the events, without reading the lake. See
  [Move to another search engine](../operations/move-engines.md).

## What Trailgrep is not

- **Not a general-purpose analytics warehouse.** The query language is built for
  investigation: find a value, filter, count, group, sort and chart over time. It joins
  only against lookup tables and earlier query results. For reporting that joins logs
  with business data, keep the tool you use for that.
  [Comparison with other approaches](comparison.md) says when each fits.
- **No SQL engine.** There is one query language and it is not SQL. Nothing in
  Trailgrep accepts a SQL statement. The SQLite files hold Trailgrep's own state and are
  not a way to query events.
- **No table format.** Trailgrep writes no Apache Iceberg tables and no Parquet files.
  What it writes to the lake is gzip JSON lines. It reads Parquet files that a source
  delivers.
- **No table catalog.** Nothing registers the objects as tables for another engine. A
  second tool finds them by bucket and key prefix, and sees the source's own fields,
  not the normalized ones.
- **Not a manager of your bucket.** Trailgrep never deletes, moves, compacts or tiers a
  raw log. The only objects it removes are the ones it wrote, and only when you set
  `landed_retention_days`. Lifecycle rules, versioning and replication are bucket
  settings that you own.

## Related pages

- [What Trailgrep is](index.md)
- [How it works](how-it-works.md)
- [Boundaries and plug points](boundaries.md)
- [Security model](security-model.md)
- [Glossary](glossary.md)
- [How ingestion works](../ingestion/index.md)
- [Usage and cost](../operations/usage-and-cost.md)

## Limits

- Local folders are the only object store that has run. The S3 and Azure Blob Storage
  clients are tested against stand-in responses, and the Google Cloud Storage client
  reuses the S3 client. None has contacted the real service.
  [Limits and status](limits.md) has the full list.
- By default landed objects are on the server's disk, not in a bucket. Set
  `objstore_url`, or back the folder up.
- An index's retention does not reach the lake. Raw logs are removed only by you.
  Landed objects are removed only when `landed_retention_days` is set, and an object
  that it deleted cannot be read into an index again.
- The index is a full copy of the indexed events, so it is storage on top of the lake:
  24 to 58% of the raw logs with Quickwit, by index profile, and 3 to 11% with the
  built-in engine, measured on public data sets on one laptop.
  [Limits and status](limits.md) and [The chunk engine](../operations/chunk-engine.md)
  have the figures and how they were measured.
- A rebuild reads every object again, which takes time and compute in proportion to
  the lake. `POST /v1/backfills/estimate` says how much before anything is read.
- A rebuild raises no alerts for history. Detection rules do not match an event that
  is more than an hour older than the newest one seen. Run a backtest over the range
  instead; see [Testing rules](../detections/testing-rules.md).
- A rebuild brings back events that were deleted from the index with a deletion
  request, unless their objects are gone from the lake too.
- A rebuild restores events only. Alerts, cases and rules are in the metadata store,
  and the built-in indexes have no objects to read again.
- The built-in engine can keep its index in a bucket, which was tested against local
  stand-ins for S3 and Azure Blob Storage only, never against a bucket of a cloud
  provider. An index kept by Quickwit in an S3 bucket has not been tested.
- Reading landed objects again was tried for one push connection of the source type
  `custom:json`. Source types that parse lines of text were not tried.
