---
title: Backfill
description: Estimate and run a backfill that indexes the files that were in a bucket before the connection existed.
order: 50
---

# Backfill

A connection reads the objects that arrive after you create it, and the newest file
that was already there. A backfill reads the rest of what was already there. Use one
after you connect a bucket with history, after you fix an index rule and want the files
read again into a new index, or to fill a gap after an outage.

A backfill belongs to an [index rule](index-rules.md). It reads every object under the
rule's prefix that matches the rule and has not been read yet. It uses the same code and
the same record of finished files as live ingest, so running a backfill twice, or while
live ingest runs, does not index an object twice.

## The shortest example

Ask for an estimate first. Nothing is read into the index:

```bash
curl -X POST http://127.0.0.1:8280/v1/backfills/estimate \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"connection_id": "con_01makfrywzhcpfmx0jb50nkxj8"}'
```

The answer says how much there is, how long it takes, what it costs at list price, and
that no alerts are raised. This one is from a run against the server code with a local
folder as the bucket, holding one small file:

```json
{
  "index": "app-audit",
  "objects": 1,
  "stored_bytes": 161,
  "truncated": false,
  "estimated_bytes": 159,
  "estimated_gb": 0.0,
  "estimated_events": 2,
  "estimated_seconds": 0,
  "estimated_duration": "0 seconds",
  "sampled_objects": 1,
  "workers": 1,
  "mode": "inline",
  "cost": {
    "currency": "USD",
    "amount": "0.00",
    "rate_per_gb": "0.10",
    "profile": "lean",
    "basis": "list price",
    "note": "The list price of the hosted service per GB ingested, with the index in your own bucket. It is the same for every index profile. The base fee of the month is not part of this amount. A self-hosted deployment pays only its own cloud bill."
  },
  "alerts": "not evaluated",
  "alerts_reason": "Detection rules are matched against events as they arrive, and an event more than an hour older than the newest one seen is not matched, so backfilled history raises no alerts.",
  "summary": "1 object, about 0.00 GB of events (2 events), about 0 seconds, about 0.00 USD at list price. No alerts are raised for this history.",
  "assumptions": [
    "Size: 1 sample object held 1.0 bytes of events per stored byte; the rest is assumed to be alike.",
    "Time: the samples are too small to time, so 10 MB of events per second is assumed for one worker.",
    "Workers: 1 (one after the other). Set `backfill_workers` to change it."
  ]
}
```

Then start it, with the same body:

```bash
curl -X POST http://127.0.0.1:8280/v1/backfills \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"connection_id": "con_01makfrywzhcpfmx0jb50nkxj8"}'
```

The answer is the backfill with the status `pending` and the same estimate. Read it
again with `GET /v1/backfills/{id}` to follow it. The finished backfill of that file:

```json
{
  "id": "bf_01makfrzhq36z9frmfhpcncjzs",
  "index_rule_id": "ir_01makfrywzjqd77fzrgy0q5c68",
  "connection_id": "con_01makfrywzhcpfmx0jb50nkxj8",
  "status": "done",
  "index": "app-audit",
  "progress": {
    "objects_total": 1,
    "objects_done": 1,
    "objects_failed": 0,
    "bytes_total": 161,
    "events": 2,
    "bytes": 159,
    "bad_records": 0,
    "percent": 100,
    "started_at": "2026-12-20T12:00:10Z",
    "finished_at": "2026-12-20T12:00:10Z",
    "error": null,
    "fix": null,
    "warning": null,
    "phase": null,
    "workers": 1,
    "mode": "inline",
    "seconds": 0.005,
    "events_from": "2026-12-18T09:15:00.000Z",
    "events_to": "2026-12-18T09:16:30.000Z"
  },
  "searchable": true,
  "alerts": "not evaluated",
  "alerts_reason": "Detection rules are matched against events as they arrive, and an event more than an hour older than the newest one seen is not matched, so backfilled history raises no alerts.",
  "follow_up": {
    "action": "backtest",
    "text": "To check this past data against the rules, run a backtest over the backfilled range: POST /v1/rules/backtest checks every rule at once, and POST /v1/rules/{id}/backtest checks one rule. Both take the body below.",
    "method": "POST",
    "path": "/v1/rules/{id}/backtest",
    "body": {"start": "2026-12-18T09:15:00Z", "end": "2026-12-18T09:16:31Z"},
    "all_rules": {
      "method": "POST",
      "path": "/v1/rules/backtest",
      "body": {"start": "2026-12-18T09:15:00Z", "end": "2026-12-18T09:16:31Z"}
    }
  }
}
```

The estimate is left out here; the backfill keeps the one it was started with under
`estimate`. You can name an index rule instead of a connection
(`{"index_rule_id": "..."}`), or set `"backfill": true` in the draft when you create the
connection.

## Done means searchable

A backfill is `done` only after the search engine has committed what it was sent. The
last object is sent with a request that waits for the commit, and the backfill then
waits out the engine's commit timeout (10 seconds unless `commit_timeout_secs` says
otherwise) counted from the last request any worker made. A search right after `done`
finds the events, and `searchable` is `true` from then on. While it waits,
`progress.phase` is `committing`. Plan for those seconds: they are in
`estimated_seconds` and named in `assumptions`.

## A backfill raises no alerts for history

Detection rules are matched against events as they arrive, and an event more than an
hour older than the newest one seen is not matched. A backfill of old events therefore
fills the index and raises no alerts, by design: you do not want a year of history to
page someone tonight.

The record says so itself, in three places: the estimate, the backfill, and the
`backfill` block of the connection all carry `alerts: "not evaluated"` with the reason
in `alerts_reason`, and `follow_up` holds the request that checks the past data.

This was tried against the server code. An active rule that alerts on failed Okta
sign-ins from one address was in place. A backfill then read a file of six such
events that were two days old. All six were indexed and searchable, and no alert was
raised.

To find out what the rules would have reported over history, run a backtest over the
range the backfill read. `follow_up.body` is that range, taken from the oldest and the
newest event time: send it to `POST /v1/rules/{id}/backtest` for one rule, or to
`POST /v1/rules/backtest` (`follow_up.all_rules`) to check the past data against all
rules at once. For the rule above and the same day, the backtest of the one rule
answered with one alert:

```json
{
  "mode": "replay",
  "alerts": 1,
  "suppressed": 13,
  "evaluations": 20,
  "range": {"start": "2026-12-18T00:00:00.000Z", "end": "2026-12-19T00:00:00.000Z"}
}
```

A backtest reports and records nothing: it creates no alert and sends nothing to a
sink. See [Testing rules](../detections/testing-rules.md).

> **Note** The line is drawn by event time, not by how the events arrived. Events in a
> backfill that happened within the last hour are passed to the rules like any late
> event and can raise an alert. See
> [Streaming and scheduled evaluation](../detections/streaming-and-scheduled.md).

## Limit a backfill to a time range

`last` reads the objects modified within that long before now. It takes a number and a
unit: `m`, `h` or `d`.

```json
{"connection_id": "con_01makfrywzhcpfmx0jb50nkxj8", "last": "7d"}
```

`since` and `until` give an exact range. All three go by the time each object was last
modified, not by the time of the events inside:

```json
{
  "index_rule_id": "ir_01ma9n5cg04sssgs0bqxf22nsh",
  "since": "2026-09-01T00:00:00Z",
  "until": "2026-12-01T00:00:00Z"
}
```

Objects modified at or after `since` and before `until` are read. Both are optional,
and `since` wins when `last` is given too. The estimate takes the same fields.

> **Note** Vendors write a log file shortly after its last event, so the last-modified
> time is close to the event time. A bucket that was copied from another bucket has the
> time of the copy on every object. For such a bucket, narrow the backfill with the
> rule's prefix instead.

## The estimate

The estimate measures where it can and says what it assumes:

| Field | Meaning |
|---|---|
| `objects`, `stored_bytes` | The objects that match and are not read yet, and their size as stored |
| `truncated` | `true` when counting stopped at 200,000 objects. Read the numbers as "at least" |
| `sampled_objects` | How many of the three newest objects were read through the real parser |
| `estimated_bytes`, `estimated_gb`, `estimated_events` | Stored bytes multiplied by the ratio of event bytes to stored bytes in the samples |
| `estimated_seconds`, `estimated_duration` | Estimated bytes divided by half the parse speed of the samples and by what the workers add, plus the commit |
| `workers`, `mode` | How many workers the backfill will use and how they run; see "Workers" |
| `cost` | `estimated_gb` at the list price per GB, which is the same for every index profile, as a decimal string in USD. The base fee of the month is not part of it |
| `alerts`, `alerts_reason` | Always `not evaluated`; see above |
| `summary` | The numbers in one sentence, for a confirmation dialog |
| `assumptions` | The sentences behind the numbers |

A sample reads only the head of an object: at most 8 MB as stored and about half a
second of parsing, cut at the last whole record. What it finds there is assumed to hold
for the rest of the object, and `assumptions` gains a line that begins with
`Sampling:`. An estimate therefore takes about as long for one 10 GB object as for a
small one. Measured on public data from a local folder: a 92.8 MB Kubernetes audit file
was estimated in 0.2 seconds at 92.3 MB of events (92.6 MB were indexed), and a 6.6 MB
gzip file of Zeek DNS logs in 0.4 seconds at 155 MB (151 MB were indexed).

For a gzip object the head says how well the first megabytes compress, which is often
not how the rest does. A gzip file records its unpacked size in its last four bytes, so
for a gzip object under 4 GB Trailgrep reads those four bytes and uses that size in place
of the head's expansion. The recorded size can only be too small (a file made of several
gzip streams records the last one, and 4 GB or more of data wraps around), so it is
used only when it is at least half of what the head expands to. `assumptions` gains a
line that begins with `Compressed size:` and says which of the two was used and how far
apart they were. This works for a folder, S3, Google Cloud Storage and Azure Blob
Storage, which can all read the end of an object without reading the rest.

> **Warning** The lines further into a file can differ from its head too. A 56 MB gzip
> file of Zeek HTTP logs unpacks to 1.38 GB, which the recorded size gives exactly; the
> head expands 4.1 times less. Its first lines are short (about 260 bytes, against 670
> over the whole file), so the estimate was 2.43 GB of events and 5.4 million events
> where 1.41 GB and 2.05 million were indexed. Before the recorded size was used the
> same file was estimated at 597 MB. Treat the estimate of a single compressed object
> as right within a factor of about two, on the high side.

When no object could be sampled, only an object whose name says it is compressed
(`.gz`, `.zst`, `.bz2`, `.snappy`, `.parquet` and the like) is assumed to expand, to 8
bytes of events per stored byte. A plain `.log`, `.json` or `.jsonl` counts as its own
size. The time then assumes 10 MB of events per second. Both are said in `assumptions`.

`estimated_gb` is the amount that counts toward usage, and `cost` prices it at the
list rate per GB. A backfill does not change the base fee of the month, so `cost` leaves
it out; see [Usage and cost](../operations/usage-and-cost.md).

## Workers

A backfill hands its objects to a bounded number of workers. The setting
`backfill_workers` is that number, from 1 to 32. Without it a running server uses 4,
or the number of CPUs when that is smaller.

| `mode` | What runs | When |
|---|---|---|
| `processes` | One Python process per worker. Parsing runs side by side | An engine a worker process can open by itself, which the built-in engine and Quickwit are, and a storage account the worker can open on its own |
| `threads` | The workers as threads. Downloads and engine requests overlap; parsing does not | When processes cannot be used |
| `inline` | One worker, in the server process | `backfill_workers` is 1, or there is one piece of work |

Only the server process writes the record of finished files, as each worker reports
back, so exactly-once per file holds for any number of workers. With the built-in
engine a worker also hands the server, just before the engine makes a request part of
the index, the position each file goes on from, and the engine publishes only when
the server has written that down. This is so for worker processes, for threads, for
one worker, and for every byte range of a large file; "A server that stops" below
says what it buys. Skipped records are counted across all of them.

One large file is shared between workers too, when its lines stand on their own: a
plain (not compressed) file in the `jsonl` format, or in `text` for a source without a
header. It is cut into byte ranges of 16 MB (`backfill_split_mb`; 0 turns this off) at
line boundaries, each line belongs to exactly one range, and a range that stopped is
continued by the next backfill. Compressed files, CloudTrail documents, CSV and Zeek
files are read whole by one worker. This works for a folder, S3, Google Cloud Storage
and Azure Blob Storage.

Each range is read from the file as it was listed. The last range of a large file is
read minutes after the listing. When the file was replaced or written to since, the
range is not read, so no line of the file that took its place comes out as a line of
the listed one. [Replay and exactly-once](replay.md) says what follows.

Measured on one machine without an engine (reading, parsing and normalising only), on
the 92.8 MB Kubernetes audit file: 22 MB/s with one worker, 37 MB/s with four and 60
MB/s with six. With an engine the rate is lower, because indexing takes its share.

Files that are read whole are handed out the largest first when there is more than one
worker, so the small files fill the gaps at the end and no worker starts the largest
file when the others have nothing left to do. One worker reads the files in the order
they are listed.

### One large compressed file

A single large gzip, CSV or Zeek file is the case workers do not help with: one worker
reads it from start to end, at the speed of one worker, whatever `backfill_workers` is.
Measured here for one worker, in megabytes of unpacked data per second, counting the
reading, parsing, normalising and the JSON line that is sent to the engine:

| Input | One worker |
|---|---|
| CloudTrail, one gzip document of 39.5 MB unpacked | 25.7 MB/s |
| Kubernetes audit, JSON lines, 30 MB | 25.9 MB/s |
| Zeek HTTP, tab-separated, gzip, 30 MB unpacked | 7.6 MB/s |

The 56 MB gzip file of Zeek HTTP logs above (1.38 GB unpacked, 2,048,442 events) took
156 seconds with one worker, without an engine. Adding workers does not change that
number. What does: more, smaller files. Zeek rotates its logs every hour and CloudTrail
writes a file every few minutes, and a folder of such files is spread over the workers.
If you produce the files yourself, write them at 100 MB to 1 GB unpacked rather than as
one file per day.

## Status

| Status | Meaning |
|---|---|
| `pending` | Saved. The server starts it within one scheduler tick |
| `scanning` | Listing the prefix to count the work |
| `running` | Reading objects. `progress` updates as each group of objects reports back, and with the built-in engine after each request of a group that is still being read |
| `done` | Every object that matched was read or had been read before, and the engine has committed |
| `cancelled` | Stopped on request. Objects already read stay indexed |
| `failed` | Stopped by an error. `progress.error` says what happened and `progress.fix` what to do |

`progress.phase` is `scanning`, `reading` or `committing` while the backfill runs.
`progress.events_from` and `progress.events_to` are the oldest and the newest event
time read so far.

One backfill per index rule can be active at a time. A second one is refused with 409
and the id of the active one.

## Cancel, fail and resume

`DELETE /v1/backfills/{id}` cancels. A backfill that has not started is cancelled at
once. A running one stops after the objects its workers are reading.

Deleting a connection or an index rule deletes its backfills with it. One that is
running then stops in the same way, and nothing of its progress is kept. The server log
has one line for it: `the backfill bf_... was deleted while it ran`.

A backfill fails as a whole when the search engine refuses events or the bucket cannot be
listed. Fix the cause, then start a new backfill of the same rule. Files that are done
are skipped, and a file that was partly indexed resumes after the last event the engine
accepted. See [Replay and exactly-once](replay.md).

A single object that cannot be read does not fail the backfill. It is counted in
`progress.objects_failed` and tried again by the next backfill, up to three attempts in
total. A read that failed because the store did not hand the object out (an I/O error,
a 5xx answer, access denied, bytes that stop coming) is none of the three: the object
is tried again by every backfill until the store answers.

### A server that stops

A server that stops while a backfill runs (a restart, a crash, a container that is
killed) picks the backfill up when it starts again. Files that are done are skipped.

With the built-in engine the record of finished files holds more than the files that
are done. For every request that was on its way it holds the receipt of the segment
the engine stored, and where each file goes on when that segment is part of the
index and when it is not. The backfill asks the engine about the receipt before it
reads the file, so events that are in the index are not sent a second time and
events that are not are sent once. Where the server stopped makes no difference:

| The server, or a worker process, stopped | What the next backfill does |
|---|---|
| Before the engine wrote the request | Sends the request. Nothing of it was stored |
| After the engine stored the segment, before the position was written down | Sends the request. The segment was never made part of the index |
| After the position was written down, before the segment was part of the index | Asks about the receipt, which cancels it, and sends the request |
| After the segment was part of the index, before the engine answered | Asks about the receipt and goes on behind those events |
| After the engine answered, before the file was recorded as done | The same |

A file that is read in byte ranges is continued range by range, behind the last
request of each range that is stored. A range that was half read is not sent again
from its first line. A worker process whose server is gone publishes nothing that
the server did not write down and takes no further files: it ends after the ones it
is reading.

When the engine cannot say what became of a request, because its store did not
answer, the backfill fails and sends nothing again. So does the next one, for as
long as the engine cannot tell. Start a backfill when the store answers again: it
asks once more and ends as `done` only when every request is accounted for.

What is counted follows the same record. A worker does not wait until its group of
objects is read to say what it stored: each time the position of a request is
written down, the requests before it are counted, and `progress.events` and
`progress.bytes` move. The request that was on its way when the server stopped was
counted by nobody. Its receipt says what it holds, and the next backfill counts it
when the engine says that the segment is part of the index, and not when it says
that it is not. So the ingest volume of the connection ends as what the index
holds, each event once. `progress` starts at zero when a backfill is picked up: it
then counts what that process counted, which is the events the stopped server had
stored and not counted and the events that were still to send. What the stopped
server had counted is in the ingest volume of the connection and in its usage, not
in that `progress`.

This was tried against the server code with the built-in engine and a local folder
as the bucket. The server process, a worker process, or both were ended at each of
these steps, for small files and for a file read in ranges, with one worker, with
threads and with worker processes. Every following backfill ended with each event
of the source in the index once, under the `_id` an uninterrupted backfill gives it.
It was not tried with the index in a bucket.

The counts were tried the same way: with one worker at each of these steps, for
small files and for one large file, and with threads and worker processes when the
segment was part of the index and when the engine had answered. Each time the
ingest volume of the connection ended as the number and the bytes of the events in
the index.

An engine that gives no receipt cannot be asked. Quickwit is one, and so is an index
of the built-in engine that was created before segments had receipts. There a
request that the engine had accepted when the server stopped, and that was not yet
recorded, is sent again by the next backfill, as [Replay and
exactly-once](replay.md) describes for a killed server process.

## Skipped records

A record that cannot be read in the format of the source is skipped, and the rest of
the file is indexed. The backfill still ends as `done`. `progress.bad_records` counts
the skipped records and `progress.warning` says what happened. This is the progress of
a backfill whose file held six events and one line that was not JSON:

```json
{
  "objects_total": 1,
  "objects_done": 1,
  "objects_failed": 0,
  "bytes_total": 261,
  "events": 6,
  "bytes": 1088,
  "bad_records": 1,
  "percent": 100,
  "error": null,
  "fix": null,
  "warning": "1 record(s) could not be read in the format of this source and were skipped. The other 6 event(s) are searchable."
}
```

A backfill that reads files and gets no event out of them is also `done`, with a
warning that tells you to check the format, the prefix or the file pattern. Read
`warning` before you trust a `done`.

To see the skipped records themselves, with the file, the line and the start of each
one, read the list of [rejected records](rejected-records.md) of the connection the
backfill belongs to.

## Limits

- Objects that live ingest has already read are skipped, so a backfill cannot be used to
  index the same files a second time into the same index. To read files again, for
  example with new transform steps, create a new index rule that writes to a new index.
- `last`, `since` and `until` use the object's last-modified time. There is no filter on
  event time.
- A backfill cannot be told to raise alerts for history. Use a backtest to see what the
  rules would have found.
- With worker processes, the detection hook sees only the events of the last hour, after
  they are indexed; with threads or one worker it sees every event before it is indexed.
  Older events are not matched by the rules either way.
- With an engine that gives no receipt, a group of objects a worker process was reading
  when it died is read again by the next backfill, so the events of the files it had
  finished in that group can be indexed twice. With the built-in engine they are not;
  see "A server that stops".
- A server that is killed in the moment between writing down that it counts a
  request and counting it leaves those events out of `progress.events`,
  `progress.bytes` and the ingest volume of the connection: the requests one worker
  finished since it last wrote a position down, which is one request of 2,000 events
  as a rule. They are in the index, and in the `events` of the file's row in the
  record of finished files.
- With an engine that gives no receipt, a worker says what it stored only when its
  group of objects is read, and what a group stored before the server stopped is
  counted when the next backfill sends it again.
- A file that is replaced while a backfill reads it in ranges is not finished. The
  ranges that were read before it was replaced stay ingested, and the new file is read
  in full under its own ETag. Lines that the new file repeats, as in a file that was
  appended to, are then in the index twice. Behind a store from a plugin, which cannot
  read by ETag, a range is read as it is and the listing is asked again after the read.
- `backfill_workers`, `backfill_split_mb` and `commit_timeout_secs` are not in the
  server's settings table yet, so the configuration file refuses them. They are read
  from the server's environment, named the way
  [Configuration](../operations/configuration.md) describes for every setting.
- A compressed file, a CloudTrail document, a CSV file and a Zeek log are each read by
  one worker from start to end. One very large file of these kinds is not made faster
  by more workers; see "One large compressed file".
- Push and pull connections have no backfill. A pull collector reads history through its
  own lookback setting; see [API pull collectors](api-pull.md).
- The estimate and the run were verified against a local folder and fakes of S3,
  Google Cloud Storage and Azure Blob Storage: not run against a real GCS or Azure
  account. Throughput against a live bucket was not measured here.
- A backfill of an Azure container that runs while an hourly blob of Azure Monitor is
  still open reads it as it is. Its events are indexed again when the connection reads
  the blob after its hour.
