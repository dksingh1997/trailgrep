---
title: Replay and exactly-once
description: Understand when a file is read again, why that does not duplicate events, and the two cases in which duplicates can appear.
order: 80
---

# Replay and exactly-once

Ingest has to survive a search engine that is down, a file that is damaged and a server
that is restarted in the middle of a file. This page explains what Trailgrep records about
each file, what it does after each kind of failure, and what that means for duplicates.

In short: each object is indexed once. An event can reach the index twice in two cases:
a server process that is killed while it is sending, and an object that is written again
under the same key. Those duplicates share an `_id`, so you can remove them at query
time.

## The shortest example

Run the same backfill twice. The second run finds nothing left to read. These are parts
of the `progress` of two backfills of one index rule, one minute apart, from a run
against the server code with a local folder as the bucket:

```json
{"objects_total": 1, "objects_done": 1, "objects_failed": 0, "events": 2, "percent": 100}
```

```json
{"objects_total": 0, "objects_done": 0, "objects_failed": 0, "events": 0, "percent": 100}
```

Afterwards this query returned 2 events and 2 distinct ids:

```query
_index=aws-cloudtrail | stats count() as events, dc(_id) as ids
```

## Event ids

Every event gets an `_id`: the first 16 hexadecimal characters of a SHA-1 hash over the
object key and the event's position among the events that object yields.

```text
_id = sha1("<object key>#<position>")[:16]
```

Reading the same object again gives the same ids. The two events of the example in
[Index rules](index-rules.md) had the ids `91b85e714155ea4d` and `08fbc30599af20ff` in
every run. The id does not depend on the content of the event or on the time of ingest.

## The file state

For each object and index rule, Trailgrep keeps one row in the table `ingest_files` of the
file `connections.db` in the data directory. The row is keyed by the rule, the object
key and the object's ETag.

| Column | Meaning |
|---|---|
| `status` | `done`, `partial` or `failed` |
| `events` | Events the search engine accepted |
| `raw_bytes` | Bytes read after decompression |
| `bad_records` | Records that could not be parsed and were skipped |
| `rejected` | Events the search engine refused |
| `error` | The last error for this object |
| `attempts` | How many times the object was tried |
| `updated_at` | When the row last changed |

This is the row of the file from the first example in [How ingestion works](index.md),
read from the database after the backfill:

```json
{
  "status": "done",
  "events": 2,
  "raw_bytes": 927,
  "bad_records": 0,
  "etag": "1b7-18f414a850ec2ad5",
  "attempts": 1
}
```

An object that is overwritten gets a new ETag and is read as a new object, from its
first event. Its events get the same ids as before, because the key is the same, and the
ones it already held are indexed a second time; see "When duplicates appear" below.

> **Note** There is no API that lists the file state. The counts reach you through the
> backfill progress and through [source health](source-health.md). To inspect single
> rows, open `connections.db` with any SQLite client on the server.

## What happens after a failure

| Failure | What is recorded | What the next run does |
|---|---|---|
| None | `done`, after the engine accepted the request that holds the object's last event | Never reads the object again |
| The search engine refuses or is down | `partial`, with the number of events it did accept. The run stops | Resumes the object after those events |
| The object cannot be read to its end (truncated, damaged compression) | `failed`. The events before the damage are indexed | Tries again, skipping what was sent, up to 3 attempts in total |
| The object is not in the store any more | `failed` | Tries again, up to 3 attempts in total |
| The store does not hand the object out: an I/O error, a 5xx answer, access denied, or bytes that stop coming | `failed`. The events before the break are indexed | A connection reads it again on its next runs, and a backfill leaves it to the next backfill. Neither uses up one of the 3 attempts; see [Landed objects](landed-objects.md) |
| The object was replaced or written to after it was listed | Nothing. The object is left out, the run goes on, and the server log has a warning | The next listing shows the object with its new ETag, and it is read as a new object from its first event |
| A record cannot be parsed | Nothing changes for the object; the record is counted in `bad_records` and kept in the connection's [rejected records](rejected-records.md) | Nothing. The object is `done` |
| The server process is killed | Objects whose events were waiting to be sent, or were accepted a moment before, have no row | Reads those objects from the start |

Events travel to the search engine in requests of up to 2,000 events or about 2 MB of
input. Many small objects share one request; a large object fills several.

## When duplicates appear

There are two cases. In both, the search engine does not replace an event that has the
same `_id`, so both copies are stored.

**A killed server process.** After a kill, objects without a row are read again from
the start. Events of those objects that the engine had already accepted are sent a
second time.

**An object that is written again under the same key.** The new ETag makes it a new
object, and it is read from its first event, not from where the last read ended. This
is what happens to a log file that a program keeps appending to, and to a file that a
copy job uploads again. In a run against the server code with a local folder as the
bucket, a file of three events that was written again with the same content left six
events with three distinct ids in the index, and the same file with one more line left
ten events with four distinct ids. For a local folder the ETag is the file's size and
modification time, so writing the same bytes again counts as a change. Deliver files
that are complete and are not changed afterwards: a new key for every delivery, which
is what cloud services do when they write logs to a bucket.

The files Trailgrep itself writes for pushed, pulled and streamed events are the
exception. Each has a key of its own and is written once, so one that was put back
with a copy of the data directory is read on from where it stopped; see
[Landed objects](landed-objects.md).

An object is read only as the one the listing described: an object in a bucket by its
ETag, a file in a local folder by its size and modification time. One that was
replaced or written to between the listing and the read is left out, and nothing is
recorded for it. A file in a local folder that is still being written is therefore
not ingested until it stops changing. This closes one way to a wrong record, where
the content of a new object was written down as done under the ETag of the old one.
It does not remove the duplicates:

- Events of a file that were sent before the change was seen stay in the index. They
  are indexed again, with the same ids, when the file is read from its first event.
- A large file that a [backfill](backfill.md) reads in pieces is held to the listing
  piece by piece, so no line of the file that took its place is read as a line of the
  listed one. The pieces that were read before the file was replaced stay ingested.
  The new file is then read in full under its new ETag, so the lines it repeats, as
  in a file that was appended to, are in the index twice.
- A store from a plugin that cannot read by ETag is read as it is, and the listing is
  asked again after the read. What was sent before that check is not taken back.

The copies have the same `_id`. To count events without them:

```query
_index=aws-cloudtrail | dedup _id | stats count() by eventName
```

To find out whether an index has any:

```query
_index=aws-cloudtrail | stats count() as copies by _id | where copies > 1
```

A normal stop, a failing search engine and a failing bucket do not produce duplicates.
The project's tests cover an engine failure in the middle of a request shared by several
objects, and a run that resumes after it: each event arrives once.

## Reading files again on purpose

A backfill skips objects that are `done`, so it cannot be used to index the same files
again into the same index. To apply a changed rule to old files:

1. Create a new index with the profile you want.
2. Create a new index rule for the same prefix that writes to the new index. A new rule
   has its own file state.
3. Start a [backfill](backfill.md) of the new rule.
4. Point your queries at the new index and delete the old one when you are done.

## Push and pull

Events from [HTTP push](http-push.md) and from [pull collectors](api-pull.md) are first
written to files in Trailgrep's own storage and then indexed through the same path, so the
rules above apply to them from that point on. Before that point:

- A push request that is sent twice is stored twice, as two files with different keys.
  The copies do not share an `_id`.
- A pull collector saves its position together with the events, so it resumes without a
  gap. A page can be read twice after a crash.

## Limits

- "Exactly once" holds for each object and index rule, not across rules. Two rules that
  cover the same prefix and write to the same index both index the object.
- The file state belongs to the index rule. A connection that is deleted and created
  again gets a new index rule, which starts from an empty file state; backfilling it
  indexes the old objects again into the same index.
- The file state is not part of the search engine's data. Back up the data directory
  together with the index; see [Backup and restore](../operations/backup-and-restore.md).
