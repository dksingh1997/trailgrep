---
title: Landed objects
description: Find the objects Trailgrep writes for pushed, pulled and streamed events, keep them in a bucket of your own, and set how long they are kept.
order: 85
---

# Landed objects

Events that reach Trailgrep by HTTP push, by an API pull or from a stream are not in a
bucket of yours. Trailgrep writes them to object storage first and indexes them from
there, so that what was indexed can be read again. These files are the landed objects.
Read this page to find them, to keep them in your own bucket, and to decide how long
they are kept.

## The shortest example

Keep landed objects for 30 days. In the [configuration file](../operations/configuration.md):

```yaml
landed_retention_days: 30
```

Or in the environment:

```bash
export TRAILGREP_LANDED_RETENTION_DAYS=30
```

The default is `0`, which keeps every landed object forever. The configuration loader
read both forms in a test run.

What follows ran against the server code with an in-memory search engine and a folder
as the object store. Three events were posted to a push connection of the source type
`custom:json`. Trailgrep wrote one object:

```text
collect/cr_01man3j0b1yppsekm5kv2akhqt/custom_json/2026/12/20/12/468f7ecf-119a-4a05-8bdb-0e5f109c3f01.ndjson.gz
```

Thirty-one days later the hourly sweep deleted it and the server log said so:

```text
connections: landed retention (30 days) deleted 1 object(s), 110 bytes, under collect/cr_01man3j0b1yppsekm5kv2akhqt/custom_json/, received from 2026-12-20T12:00:00Z to 2026-12-20T13:00:00Z
```

The events stayed searchable. This query still counted three:

```query
_index=custom-json user=alice | stats count() as events
```

## Where they are kept

Landed objects are in the object store that the setting `objstore_url` names. Without
the setting that is the folder `objects` in `data_dir`.

Every key has this layout:

```text
collect/<collect rule id>/<source folder>/<yyyy>/<mm>/<dd>/<hh>/<uuid>.ndjson.gz
```

| Part | Holds |
|---|---|
| `collect/` | The same for every landed object |
| `<collect rule id>` | The collect rule of the connection: `cr_` and 26 characters. `GET /v1/connections/{id}` shows it as `collect_rule_id` |
| `<source folder>` | The source type, with every character other than letters, digits, `.`, `_` and `-` replaced by `_`: `okta:system` is `okta_system` |
| `<yyyy>/<mm>/<dd>/<hh>` | The date and hour, in UTC, at which the server received the oldest event of the object. It is the server's clock, not the time inside the events |
| `<uuid>` | A random name |

An object is a gzip file of JSON lines: one event on each line, as it was received.
Trailgrep adds nothing to the events in the file. `_time`, `_type` and the other
reserved fields are added when the file is indexed. Each push request, each poll of a
pull connection and each batch read from a stream writes an object of its own.

On a folder store you can list the objects and read one with:

```bash
find trailgrep-data/objects/collect -name '*.ndjson.gz'
gunzip -c trailgrep-data/objects/collect/cr_01man3j0b1yppsekm5kv2akhqt/custom_json/2026/12/20/12/468f7ecf-119a-4a05-8bdb-0e5f109c3f01.ndjson.gz
```

```text
{"timestamp":"2026-12-20T12:00:00Z","user":"alice","message":"request 0 served"}
{"timestamp":"2026-12-20T12:00:01Z","user":"alice","message":"request 1 served"}
{"timestamp":"2026-12-20T12:00:02Z","user":"alice","message":"request 2 served"}
```

Which connections write landed objects:

| Connection | Writes landed objects | Where the events can be read again |
|---|---|---|
| `push` (HTTP, Splunk HEC, OTLP, Elasticsearch bulk, syslog listeners) | Yes | The landed objects |
| `pull` | Yes | The landed objects, and the vendor's API for as long as the vendor keeps the events |
| `stream` | Yes | The landed objects, and the stream for as long as it keeps the records |
| `s3` (a bucket or a folder) | No | Your own files, where they are |

A bucket connection reads your files in place. Trailgrep does not copy them.

## Keep them in your own bucket

Set `objstore_url` to a bucket and a prefix:

```yaml
objstore_url: s3://example-trailgrep-data/landed?region=us-east-1
landed_retention_days: 90
```

The configuration loader read this file in a test run. With it, the key above is
stored as `landed/collect/cr_.../custom_json/2026/12/20/12/....ndjson.gz` in the bucket
`example-trailgrep-data`.

| URL | Store |
|---|---|
| `file:///absolute/folder` | A folder on the server |
| `s3://bucket/prefix` | Amazon S3. Options after `?`: `region`, `endpoint`, `addressing_style`, `role_arn`, `external_id`, `profile` |
| `gs://bucket/prefix` | Google Cloud Storage. Option: `endpoint` |
| `az://container/prefix` | Azure Blob Storage. Options: `account`, `endpoint` |

The server needs to list, read, write and delete objects under the prefix. A push
request deletes the file it wrote under `arriving/` when it has moved it or was
refused, and retention deletes old landed objects.

> **Note** No bucket was contacted while this page was written. The URL forms are the
> ones the object store module accepts, and retention was tested against a folder
> store. The sweep lists and deletes through the same interface for every kind of
> store.

A push request writes its events next to them first, under `arriving/` in the same
store, and moves the file to its key under `collect/` when the request is accepted.
A file under `collect/` is therefore of a request that was accepted, and nothing reads
a file under `arriving/`. See
[A request that was not accepted](#a-request-that-was-not-accepted).

Give the landed objects a bucket or a prefix of their own. Do not point `objstore_url`
at the bucket and prefix that a bucket connection reads.

## Retention

With `landed_retention_days` set to a number from 1 to 36500, the server deletes old
landed objects once an hour. The process that runs the scheduler does it; see the
`scheduler` setting. The setting is read when the server starts.

An object is deleted only when all of these hold:

1. Its key matches the whole layout above: `collect/`, a collect rule id, a source
   folder, a real date and hour, a UUID and `.ndjson.gz`.
2. The hour in its key ended more than the retention ago. An object received at 11:01
   on December 20 is in the hour that ends at 12:00, so with 30 days it can go from
   12:00 on January 19.
3. It was last modified more than the retention ago. An object that you restored or
   copied back yesterday is kept, whatever its key says.
4. It has been indexed. An object that still waits to be indexed is kept, however old
   it is.

Everything else is left alone:

- The sweep lists only `collect/` and `arriving/` in the store of `objstore_url`. It
  never opens the storage account of a bucket connection, so the files of a bucket
  connection are never deleted by Trailgrep, at any setting.
- A file under `collect/` whose key does not match the layout is not deleted, even
  when it is old. That covers a file you put there by hand, a key with another ending
  and a key with a date that does not exist.
- A test keeps a folder that is at once the object store and the folder of a bucket
  connection. After the sweep the landed objects are gone, and the connection's own
  files and seven look-alike keys are unchanged, byte for byte.

The sweep also deletes what push requests left under `arriving/`: a file there whose
name has the layout Trailgrep writes, whose hour ended more than the retention ago and
that was last modified more than the retention ago. Such a file was never accepted and
is never indexed, so the fourth condition does not apply to it. It is counted by
itself, as `provisional`, and a backfill is not told that it is gone. Any other file
under `arriving/` is left alone.

One object that cannot be deleted does not stop the sweep. The failure is logged, the
other objects are deleted, and the object is tried again an hour later.

### What a sweep records

A sweep that deleted something, or failed to, writes three things:

- One line in the server log for each connection prefix, as in the example above.
- One event in the `_audit` index with the action `landed_objects.delete` and the actor
  `system`. Its `outcome` is `failure` when an object could not be deleted or the store
  could not be listed.
- A note for each collect rule, which a later backfill reads.

A sweep that found nothing to delete writes nothing.

```query
_index=_audit action=landed_objects.delete | table _time, outcome, detail.retention_days, detail.removed, detail.bytes, detail.failed, detail.kept_pending
```

| Field of `detail` | Meaning |
|---|---|
| `retention_days` | The setting at the time of the sweep |
| `cutoff` | Objects had to be older than this time |
| `removed`, `bytes` | How many objects were deleted and their stored size |
| `failed` | Objects that could not be deleted |
| `kept_pending` | Old objects that were kept because they were not indexed yet |
| `provisional` | Old files under `arriving/` that were deleted. They are not among `removed` |
| `prefixes` | For up to 50 prefixes: the prefix, the number of objects, their bytes, and the oldest and newest hour deleted |
| `prefixes_total` | The number of prefixes that objects were deleted under |

### What is left after a deletion

Deleting a landed object does not delete events. An index that was built from the
object answers searches as before; how long the index keeps events is a separate
setting, see [Retention and deletion](../operations/retention-and-deletion.md).

What you lose is the way back. The events of a deleted object cannot be indexed again
from Trailgrep's copy. A [backfill](backfill.md) over the prefix says so instead of
finding nothing in silence. This is the `summary` of
`POST /v1/backfills/estimate` for the connection of the example, after the sweep:

```text
0 objects, about 0.00 GB of events, about 0 seconds, about 0.00 USD at list price. No alerts are raised for this history. 1 object that Trailgrep had written under collect/cr_01man3j0b1yppsekm5kv2akhqt/ was deleted by retention (`landed_retention_days` was 30), the newest received before 2026-12-20T13:00:00Z, and cannot be read again. Events that were indexed from them stay searchable.
```

The same answer carries the figures as `removed_by_retention`, and a backfill that ran
carries them in `progress.removed_by_retention` with the sentence in
`progress.warning`:

```json
{
  "prefix": "collect/cr_01man3j0b1yppsekm5kv2akhqt/",
  "objects": 1,
  "bytes": 110,
  "newest": "2026-12-20T13:00:00Z",
  "last_removed_at": "2027-01-20T12:00:10Z",
  "retention_days": 30
}
```

## A landed object that is lost before it is indexed

A landed object can go missing before its events are indexed: the disk is not mounted,
a lifecycle rule of the bucket deletes it, or someone removes it. A file can also be
cut short. Trailgrep does not take such an object for indexed. The run fails with an
error that names the object, and the connection is not `healthy` until a run succeeds.

What happens next depends on how the events arrived.

**A pull connection** asks the vendor again. The position is not moved past a poll
until every file of that poll is indexed, so the vendor is asked from the position
before the poll. Trailgrep writes down, with each poll, which event went into which
file, and uses that when the answer comes:

| The file | What Trailgrep does with the vendor's answer |
|---|---|
| Was indexed to its end, and then lost | Nothing. It is not missed, and the vendor is not asked because of it |
| Is still there and readable | Indexes it first. Its events are left out of the answer, so they are stored once |
| Is lost, and nothing of it was indexed | Indexes its events from the answer |
| Is lost, and a part of it was indexed | Writes the file again from the answer, under the same key, and goes on after the events the engine already has |

A file that is cut short, is empty or holds something else than was written is treated
as lost. It stays in the store, and Trailgrep writes it down as a file that was given
up, so that a [backfill](backfill.md) does not index what it holds now. A file that
holds what was written and still fails 3 times, because a
transform step fails on one of its events, is given up and counted as a failed file as
before: the vendor's answer would end the same. An answer that holds only a part of a
partly indexed file is not used; the vendor is asked again.

What the vendor's answer does not hold is waited for over 5 polls. The environment
variable `TRAILGREP_CONNECTIONS_REFETCH_POLLS` sets the number. It is a whole number
from 1 to 1000, read when the server starts; the default is 5. If the vendor has
not sent the lost events by then, the run says how many events are not indexed. If a
partly indexed file could not be put together again, the run says how many events may
be stored twice. In every other case each event of the poll is stored once.

**A stream connection that reads Kafka** reads the events again from the topic. With
each file Trailgrep writes down which events went into it and which offsets of which
partitions they came from. When the file is lost, the reader reads those offsets a
second time, takes exactly the events the file held, and writes the file again under
the same key. The saved offsets do not move, and nothing else of those offsets is
stored a second time. The run that finds the file missing fails and says that the
events are read again. The next run writes the file and indexes it, and the connection
is `healthy` again.

| The file | What Trailgrep does |
|---|---|
| Was indexed to its end, and then lost | Nothing. It is not missed |
| Is lost, and nothing of it was indexed | Writes it again from the topic and indexes it |
| Is lost, and a part of it was indexed | Writes it again from the topic and goes on after the events the engine already has |
| Is cut short, is empty or holds something else than was written | The same as a file that is lost |
| Is in the store again when the topic was read | Indexes the file that is there, and does not write over it |

The topic may not hold the events any more, because its retention removed them. Then
they cannot be read again, and Trailgrep says so:

- A file of which no event comes again is given up and counted as a failed file.
- A file of which a part comes again is written with that part and indexed. If a part
  of the lost file was indexed before, the run says how many events may be stored
  twice.
- In both cases the run fails with the number of events that are not indexed, the
  server's log has the same sentence, and the connection is `warning` for 24 hours with
  the problem `stream_gap`; see [Source health](source-health.md#data-that-is-wrong).

The events of a lost file are held in memory until the file is written again, so at
most 4 lost files of one connection are read again at a time. The others wait for the
next runs. The environment variable `TRAILGREP_STREAM_REREAD_FILES` sets that number.
It is a whole number from 1 to 64, read when the server starts; the default is 4.

**A push connection, and a stream connection that reads Kinesis,** cannot ask again.
Trailgrep looks for the object on 3 runs in a row, because a disk that is not mounted
lists as empty and comes back. After that the object is given up, counted as a failed
file in [Source health](source-health.md), and its events have to be sent again. The
environment variable `TRAILGREP_CONNECTIONS_GONE_ATTEMPTS` sets the number of runs. It
is a whole number from 1 to 1000, read when the server starts; the default is 3.

An object that was indexed to its end and is lost after that is not missed, also when
it was still on the list of what waits: a run that stopped between indexing an object
and taking it off the list leaves it there. Trailgrep writes down what the store called
each object when it first looks at it, and its record of what was read says by that
name that the object is done. Where that name was not written down, the record is
found by the key of the object: a list that an earlier version saved, and an object
that a [backfill](backfill.md) indexed before the connection had looked at it. Such an
object is taken off the list, and no run fails because of it.

The buffer objects of one pushed request are put on the list together or not at all.
A request that is answered 503 because the list could not be written to leaves none of
its objects on the list: nothing of it is indexed, and the events are stored once when
the sender sends the request again. The objects that were already written for the
refused request are taken out of the store again. One that cannot be removed just then
stays there under `arriving/`, is named in the log, and is not read by anything. The
connection removes it at its next look.

## A buffer file that no list names

The list of what waits to be indexed is in `connections.db`. The buffer files are in
the object store. After a restore of an older `connections.db`, or when that database
was lost, the store holds files of a push connection that no list names. Some of them
hold events whose sender was answered 200 and has thrown them away.

A push connection therefore looks through its own folder: when a server process first
runs it, and once an hour after that (`TRAILGREP_CONNECTIONS_UNLISTED_SECONDS`, 60 to
604800 seconds, default 3600). It does not need to be told of a restore. For a file
that is on no list and that the database has no record of, it asks the index, because
every event names the file it came from:

- The index holds events of the file. They are written down as read, and the file is
  read on after them. A file that was indexed to its end is not indexed again.
- The index holds nothing of the file. The file is put on the list and indexed.

Only a file under `collect/` is taken in this way. A file of a request that was not
accepted is not under `collect/`, whatever the database knows or has forgotten; see
[A request that was not accepted](#a-request-that-was-not-accepted). Two kinds of file
are left that the look cannot tell from an accepted one, and their events are in the
index twice when the sender sent them again:

- A request whose process was killed after its file was moved to `collect/` and before
  the sender got its 200. The move is the last step before the answer.
- A file that an earlier version left under `collect/` for a request it did not
  accept, when the database that knew of the file was replaced before this version
  had looked through the folder with it. See
  [Files of an earlier version](#files-of-an-earlier-version).

So it is said: the server log names the files that were taken in, and the health of
the connection shows for 24 hours how many there were.

Where a look ended is kept with the connection, so the next one starts there and not
at the oldest file. A look reads at most 336 hours of the folder and 20,000 files in
one run and goes on in the next. The first look after a new `connections.db` asks the
index about every file in the folder, which takes one question for each file the index
holds.

After `trailgrep restore`, the first run of each push connection looks through its
folder before it indexes anything. It also asks the index about the files that the
restored list names: a file that waited when the backup was written may have been
indexed since, and is then not indexed again. A request that was being stored while
the backup was written is in the backup half done. When it was answered 200 afterwards
its file is under `collect/` and is asked about like the others. When it was refused,
or its process was killed, its file is under `arriving/` and is left out, also when
the restored list names it. The restore note keeps its part `buffers`
open until every push connection that is not paused has looked through its folder to
the end. See [Backup and restore](../operations/backup-and-restore.md).

Retention deletes no buffer file of a push connection in an hour that the
connection has not looked through yet.

API pull and stream connections are not looked through. Their position is in the same
database as their list and goes back with it, so the vendor is asked again and the
stream is read again from the position in the backup.

## A request that was not accepted

A push request is stored in steps, and the place of its file says how far it got. That
is in the object store and not in `connections.db`, so it holds on any database: the
server's own, one that `trailgrep restore` put back, or a new one.

1. The events are written as a file under a provisional name:

    ```text
    arriving/<collect rule id>/<source folder>/<yyyy>-<mm>-<dd>-<hh>-<uuid>.ndjson.gz
    ```

2. The object is put on the list of what waits to be indexed.
3. The file is moved to its key under `collect/`. From here on the request is
   accepted.
4. The sender is answered 200.

A request that is refused at any step is answered 503 and takes back what it did. A
process can be killed between any two steps. What is found afterwards:

| What is in the store | What it means | What happens |
|---|---|---|
| A file under `arriving/`, its object on no list | The request was refused and the file could not be removed, or the process was killed before step 2 | Never indexed. The connection deletes it |
| A file under `arriving/`, its object on the list | The process was killed between steps 2 and 3, or a refused request could take back neither | Never indexed. From the connection's next run on it is not counted in `pending_objects`, and it is no missing file. The connection takes the object off the list and deletes the file |
| A file under `collect/`, its object on the list | Accepted | Indexed |
| A file under `collect/`, its object on no list | Accepted, and the list was lost or is older | Indexed once; see [A buffer file that no list names](#a-buffer-file-that-no-list-names) |

The sender of a request that was not answered 200 sends it again, and the events are
stored once. This holds in either order of the retry and a restore.

One window is left. A process that is killed between steps 3 and 4 has stored the
events, and the sender, which got no answer, sends them again: they are in the index
twice. No order of the steps removes this. It is the at-least-once of a push; see the
limits of [HTTP push](http-push.md). Step 3 is the last one so that the window is as
short as it can be. In a folder store it is one rename, with no write to a database
after it. A request of more than 8 MiB is several files, which are moved one after
the other: a process that is killed between two of the moves has stored a part of the
request.

Files under `arriving/` do not pile up:

- The file of a refused request is deleted at the connection's next look.
- Any other file is deleted at the first look after the hour in its name has been
  over for 10 minutes. No request can be at work on it by then: a request that is, finds its file gone and
  is answered 503. The environment variable `TRAILGREP_CONNECTIONS_ARRIVING_SECONDS`
  sets the time, from 10 to 86400 seconds, read when the server starts; the default
  is 600.
- A connection that is paused or deleted is not looked through. What it left under
  `arriving/` is deleted by [retention](#retention), when that is on.

The Splunk HEC, OpenTelemetry and Elasticsearch-compatible endpoints and the syslog
listeners store a request the same way. API pull and stream connections have no sender
to answer and write their files under `collect/` at once.

### Files of an earlier version

An earlier version wrote the file under `collect/` at once. That a request was not
accepted was written down in `connections.db` only: each file was written down as on
its way before it was written, until it was on the list, and as given up when its
request was refused and the file could not be removed.

This version reads those files as before. A file that was accepted is indexed once,
also after a restore. A file that is written down as given up, or that has been on its
way for more than an hour and 10 minutes, is not indexed, and the connection deletes
it at its next look, so that no later restore can take it for an accepted file. The
file of a refused request goes at the first run after the upgrade.

What cannot be told: such a file after a restore of a backup from before its request,
when this version has never run on the database that knew of it. It is then indexed
like an accepted file. After an upgrade, start the server on its own databases and
let each push connection run before you restore an older backup. When a server
process was killed shortly before the upgrade, wait for a look that comes more than
an hour and 10 minutes after the kill: a connection looks when the server starts and
once an hour after that.

## A buffer file that was put back

A data directory that was copied to another disk, or put back from a copy, holds the
same buffer files under the same keys. A folder store tells files apart by their size
and the time they were written, so every file of such a copy counts as written again.
A file of your own in a bucket connection is then read from its first event; see
[Replay and exactly-once behavior](replay.md). A buffer file is not.

Trailgrep writes a buffer file once, under a key no other file gets. What its record
says was read of that key therefore holds for the file as it is now:

| The file, before it was put back | What Trailgrep does with the file that is there now |
|---|---|
| Was indexed to its end | Nothing. It is not read again |
| Was indexed in part | Reads on after the events the engine already has |
| Was not read yet | Reads it from its first event |

This holds for the buffer files of a pull, a push and a stream connection, for a file
that was put back more than once, and for a poll or a list that an earlier version of
Trailgrep saved. Such a version did not write down what the store called each file, so
the record is found by the key alone. In a test, a poll of three files of which one
was indexed was saved the way the earlier version saved it, every file was written
again with the same content, and the server was started: the index held three events
afterwards, each once, and the vendor was not asked for the poll again.

A file of a poll that was put back with other content, or cut short, is treated as
lost, as the section before describes.

## A file that is there and cannot be read for a while

A store can list a file and fail to hand it out: the disk answers an I/O error, the
bucket answers 503 or refuses the request, or the bytes stop coming half way. That says
nothing about the file, so Trailgrep does not count such a read as one of the 3
attempts a file has. This holds for the buffer files of a pull, a push and a stream
connection and for the files of a bucket connection:

- The file stays one that is still to be read. The position of a pull does not move
  past its poll, a pushed or streamed file stays on the list, a queue notification is
  not acknowledged, and a listing shows the file again.
- The run fails with an error that names the file and what the store said, after
  everything else of the run was done. The connection is `delayed`, and `failing`
  after 3 such runs in a row; see [Source health](source-health.md).
- The next runs come later and later while the store hands nothing out: after 10
  seconds, then 20, doubling up to 15 minutes. A run that did index other files is
  followed by the next one at the usual time, so one file that the store refuses does
  not hold the others back. When the store answers again the file is indexed, every
  event once, and the connection is `healthy` again.

A file that cannot be read for what it holds (cut short, damaged compression) is given
up after 3 attempts as before, and so is a file that the store says is not there any
more.

A [backfill](backfill.md) does not count a read the store failed either. It counts the
file in its `progress.objects_failed` and leaves it as one that is still to be read:
the connection, or the next backfill, reads it when the store answers again. In a
test, four backfills ran one after the other against a folder that listed a file and
answered an I/O error to every read. The file had used up none of its attempts, and
the backfill after the folder was back indexed its three events.

## Limits

- A buffer file under `collect/` that no list names and that the index holds nothing
  of is indexed without knowing whether its sender got the answer. A request whose
  process was killed between the move of its file and the answer is among them, and
  so is a file that an earlier version left behind for a request it did not accept,
  when an older database is restored before this version has looked through the
  folder.
- A file under `arriving/` of a connection that is paused or deleted stays in the
  store until retention deletes it. With retention off it stays.
- In a bucket there is no rename: the file is copied to its key and deleted under
  `arriving/`. That is two requests and not one step, so the window between the move
  and the answer is longer there. It was tested with a store that has no rename, and
  not against a bucket.
- A file that could not get its key, could not be put back under `arriving/` and
  could not be removed, all in one refused request, stays under `collect/`. Only
  `connections.db` says that it was refused, and the connection deletes it at its
  next look. A restore before that look takes it for an accepted file.
- Reading a lost file again is built for Kafka. A Kinesis stream could be read again
  from a sequence number; that is not built.
- A file that a Kafka stream connection wrote with an earlier version has no record of
  its events and offsets. When it is lost it is looked for on 3 runs and given up.
- What is written down for a file of a stream is 16 characters for each event, kept
  with the reader's positions until the file is indexed.
- Trailgrep tells the events of a poll apart by their content. An event that the vendor
  sends with other content when it is asked again is stored a second time.
- What is written down for a poll is 16 characters for each event, kept with the
  connection's position until the poll is indexed.
- A poll that was saved by an earlier version has no record of which event went into
  which file. What a file of it holds is then read from the file itself. A file of such
  a poll that was indexed to its end and is lost is not missed. One that was indexed in
  part and is lost cannot be told apart in the vendor's answer: its events are asked
  for again, those that were indexed are stored a second time, and the run says how
  many.
- A buffer file that was put back is told by its key. A file that somebody writes
  under the key of a buffer file with other events is taken for that buffer file: of a
  push or a stream connection it is read on after as many events as were indexed of
  the first one. Do not write files of your own under `collect/` or `arriving/`.
- Retention is one number for the whole server. There is no setting for one connection
  or one source type.
- Age is counted in whole hours of arrival, not from the time inside the events. A
  file of last year's events that arrived today is kept for the full retention.
- Changing the setting needs a restart. Lowering it deletes at the next sweep
  everything that is older than the new number.
- A deletion cannot be undone by Trailgrep. Turn on versioning in the bucket if you need
  a way back.
- The objects of a connection that you deleted stay in the store. Retention deletes
  them like any other landed object once they are old enough. With retention off they
  stay until you delete them.
- A lifecycle rule of the bucket can delete landed objects too. Trailgrep does not
  know about those deletions: a backfill then finds fewer objects and does not say
  why. A lifecycle rule also does not wait for an object to be indexed.
- A stream reader that you run in your own script writes under the prefix you give it,
  without a collect rule id; see [Streams](streams/index.md). Retention does not touch
  those files.
- Retention was tested against a folder store only. No S3, Cloud Storage or Azure
  bucket was contacted.
