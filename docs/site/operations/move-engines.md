---
title: Move to another search engine
description: Copy every index of a deployment from one search engine to another with one command, check the copy, switch the server over, and go back if you must.
order: 55
---

# Move to another search engine

Trailgrep keeps its events in a search engine and talks to it through one small
interface, so the engine can be changed. `trailgrep engine move` copies every index of
a deployment from the engine in use to another one, checks the copy, and then tells you
the two settings to change. The engine in use is only read. This page says when to
move, what the command does and checks, what it leaves alone, and how to go back.

## The shortest example

Stop the server, then copy everything to another engine. The deployment of this example
runs Quickwit, named by `TRAILGREP_ENGINE=quickwit` in the environment of the command,
and the copy goes to Trailgrep's built-in engine (`chunk`), in the folder `chunks` of
the data directory:

```bash
trailgrep engine move --to chunk
```

```text
Moving from quickwit at http://127.0.0.1:7280 to chunk at /srv/trailgrep/data/chunks.

INDEX       EVENTS  PROFILE  RETENTION  ON TARGET  ACTION
cloudtrail  4200    lean     90 days    no         copy
okta        310     full     for ever   no         copy

INDEX       STATUS  SOURCE  TARGET  DAYS COMPARED  RESULT
cloudtrail  moved   4200    4200    6              verified
okta        moved   310     310     3              verified

Every index verified. To use the new engine, change these two settings and restart the server:
  engine: chunk
  engine_url: /srv/trailgrep/data/chunks
or, in the environment of the server:
  TRAILGREP_ENGINE=chunk
  TRAILGREP_ENGINE_URL=/srv/trailgrep/data/chunks
The engine in use (quickwit at http://127.0.0.1:7280) was not changed. To go back, set the two settings to it again and restart the server.
```

Change the two settings, start the server, and it runs on the new engine.

> **Note** This output comes from a run of the command in which a stand-in answered for
> Quickwit, so that the names and numbers are small. The data directory was a scratch
> folder, written here as `/srv/trailgrep/data`. A move from a real Quickwit node is
> described under "What was run".

## When to move

- You want a separate search service, a Quickwit node, in place of Trailgrep's built-in
  engine (`chunk`), which a deployment starts with: `--to quickwit`.
- You are moving the deployment to another machine or cluster and want the events to
  come with it. The same provider at another address counts as another engine:
  `--to quickwit --to-url http://new-node.example.com:7280`.
- You run Quickwit and want the smallest index and no search service to run:
  `--to chunk` copies everything to the built-in engine, which needs no service; see
  [The chunk engine](chunk-engine.md). With `--to-url s3://bucket/prefix` the copy goes
  into a bucket.
- You want to try another engine next to the one in use. The copy changes nothing on
  the engine in use, so you can compare the two and decide later.

You do not need this command to move the server itself. Alerts, cases, rules, users
and connections are in the data directory; see
[Backup and restore](backup-and-restore.md).

## Before you start

1. Start the new engine when it is a service, and make sure the machine you run the
   command on can reach both engines.
2. Stop the Trailgrep server, and anything else that writes to the engine in use: a
   second server, a `trailgrep ingest` on a timer. Events that arrive while the indexes
   are copied may or may not be in the copy. The command looks at the engine in use
   again when the copy is made, says when it changed, and does not call such an index
   verified.
3. Look at what the deployment uses now:

```bash
trailgrep engine show
```

```text
provider      quickwit
address       http://127.0.0.1:7280
answers       yes
index prefix  trailgrep-
indexes       2
events        4510

INDEX       EVENTS  PROFILE
cloudtrail  4200    lean
okta        310     full
```

4. See what a move would do, without writing anything:

```bash
trailgrep engine move --to chunk --dry-run
```

The engine in use is the one the command line names, like for every other command:
`--engine` and `--engine-url`, or `TRAILGREP_ENGINE` and `TRAILGREP_ENGINE_URL`. With
none of them set it is the built-in engine, in the folder `chunks` in the data directory.
Run the command with the same environment as the server and it reads the engine the
server uses. `TRAILGREP_ENGINE_INDEX_PREFIX` applies to both engines: the indexes have the
same names on the new engine.

## What the command does

First it makes sure the two engines are two. It refuses a `--to` and `--to-url` that
name the engine in use. Two addresses can still lead to one engine, so before it copies
anything it creates a small empty index with a random name (`move-check-...`) on the
new engine, asks the engine in use whether it has that index, and deletes it again.
When the engine in use has it, the command stops and nothing is copied or deleted.

Then, for each index of the deployment, the built-in ones for audit events, usage and
detections included:

1. It reads the settings of the index from the engine in use: the
   [index profile](../ingestion/index-profiles.md), the retention in days and the
   commit timeout. It creates the index on the new engine with the same three.
2. It asks the engine in use how many events each UTC day holds.
3. It copies the events one day at a time, in pages of 2,000, newest first. The next
   page starts after the last event of the page before, so no event is skipped or read
   twice, however many share a timestamp. One page is in memory at a time. A line on
   standard error says how far each index is.
4. It waits until the new engine has made the events searchable, then compares the
   counts and, when they are equal, the events themselves.
5. It reads the events of the engine in use once more and counts them again. The copy
   took a while, and the index is verified only when the engine in use still holds
   what was read from it.
6. When every index is done, it counts each of them on the engine in use one last
   time, and lists the indexes of the engine in use again.
7. It tells each index that verified which index it is a copy of, and as of when: the
   moment the command started to read it. See "Ingest after the move".

An event is copied as the engine in use stores it: every field with its value, its
time, its type, its id, the file it came from and the time it was ingested. The text
that a bare search term looks in is not stored by any engine, so it is built again from
the stored event, the same way ingestion builds it.

Use `--index` to move one index, or several: `--index cloudtrail --index okta`.

## What it checks

- **The total.** Both engines hold the same number of events in the index.
- **Each day.** Both engines hold the same number of events on each UTC day. The column
  `DAYS COMPARED` says how many days were compared.
- **The events.** When the counts agree, the events of each UTC day are compared.
  Every event of the day is read on both engines and gives a number, a SHA-256 hash
  of its `_id` and the second of its `_time`, and the numbers of a day are added up.
  A day whose sums differ holds other events on the new engine than on the engine in
  use: the lines below the table name the days, and `--json` lists them in
  `content_differences`. Equal counts alone do not show that: a copy can miss one
  event and hold another twice. An event without an `_id` is compared by the second
  of its `_time` and all of its fields.
- **The engine in use stood still.** What the command says of an index it says of
  the engine in use as it is when the command ends, not as it was when it began. After
  the copy, the events of each UTC day are read from the engine in use a second time
  and must give the same number as the first time, and the index is counted again, by
  day. A count alone would not do: one event that arrives while another is deleted
  leaves it as it was. When every index is done, each is counted one last time. An
  index whose events changed meanwhile is not verified. The lines below the table say
  `the source changed while the index was copied`, with each day and the number of
  events it held then and holds now, the column `SOURCE` shows the number at the end,
  and `--json` lists the days in `source_changes`. An index that was made on the
  engine in use during the move is listed with the status `new`: it was not copied.
  See "When the engine in use changed".
- **Every answer was whole.** The built-in engine says so when an answer leaves out
  events that are stored: segments of the index have no receipt, or the engine
  could not tell whether they have (see [The chunk engine](chunk-engine.md)). An
  index that is answered that way, on either engine, is not counted and not copied
  from: it is reported as failed with `the engine said that its answer leaves out
  events that are stored in the index`. Run `trailgrep engine verify` on that
  engine, which names the index, and run the move again. Until 31 December 2026 the
  command copied and counted what it was answered, and called a copy verified
  that was short of those events.
- **The settings.** The index profile and the retention are the same on both. A commit
  timeout that differs is reported as a note, not as a failure.
- **Rejections.** The new engine refused no event.

An index that fails one of these is marked `NOT VERIFIED`, the lines below the table
say what differs, and the command ends with exit status 1. Do not switch the server
over until every index says `verified`.

What the comparison of the events costs: the engine in use is read twice, while the
events are copied and once more after the copy. The new engine is read once in full
after the copy. An index that is on the new engine already is read in full on both,
once. When the counts differ, nothing more is read: the index has failed already.
`--dry-run` compares counts only.

The command does not compare the events field by field. An event with an `_id` is
taken for the same event when its `_id` and its time are the same, because engines
spell some values differently. A copy whose `_id` and time are right and whose other
fields are not passes.
To see the values for yourself, run a few of your own queries against both engines
before you switch. `--engine` and `--engine-url` name the engine a command asks:
`trailgrep --engine chunk --engine-url /srv/trailgrep/data/chunks query "..."` asks the
new one of the example.

## Run it again

Running the command a second time is safe. A day that already holds the same events
on the new engine is not copied again, so:

- an index that was moved is not copied again. The first table says
  `compare, already there`: its events are read on both engines and compared before
  it is called verified;
- a move that stopped between two days goes on with the missing days;
- an index in which a day was copied in part is reported as `differs`, and nothing is
  written to it, because copying that day again would double some events. So is an
  index in which a day holds the same number of events and other events. Nothing is
  written and nothing is deleted. Pass `--force` to delete the index on the new engine
  and copy it whole.

`--force` deletes only on the new engine, never on the engine in use. The check
described under "What the command does" runs before it deletes anything.

### When the engine in use changed

The command says `the source changed while the index was copied` (or `after the index
was compared`, when it happened while a later index was moved) and ends with exit
status 1. Something still writes to the engine in use or deletes from it. Find it and
stop it, then run the command again. What the second run does depends on what changed:

- **Events that the copy holds too.** They reached their day before the command read
  it. Nothing is copied: the events are compared, and the index verifies.
- **Events on a day the copy does not have,** or a whole index that was made during
  the move. The day, or the index, is copied.
- **Events on a day that was copied before they arrived,** and events that were
  deleted after their day was copied. The copy holds that day in part, or holds events
  that are gone, and the command does not complete a day: it would double events. The
  index is reported as `differs`, and `--force` copies it whole. With `--index` only
  that index is copied again.

## What it does not move

- **The metadata.** Rules, alerts, cases, users, API keys, connections and saved
  queries are in the SQLite files of the data directory, not in the engine. They stay
  where they are and work with either engine. Nothing has to be done for them.
- **Your raw logs.** They stay in your object storage.
- **Pending deletions.** A deletion of events that the engine in use has not applied
  yet is not carried over to the new engine: the events it names are copied with the
  rest. Look at `trailgrep index deletions <name>` before the move and let the
  deletions finish, or delete the events again after the switch. See
  [Retention and deletion](retention-and-deletion.md).
- **Indexes of other deployments** that share the engine under another prefix.

## Switch over

When every index is verified, change the two settings where the server reads them (the
configuration file or the environment, see [Configuration](configuration.md)):

```yaml
engine: chunk
engine_url: /srv/trailgrep/data/chunks
```

Start the server and check it:

```bash
trailgrep engine show
trailgrep doctor
```

Keep the old engine and its data until you are sure. It costs disk space and nothing
else.

## Ingest after the move

`trailgrep ingest` remembers in the data directory which files it ingested, for each
index apart. The index on the new engine is another index than the one the files went
into, so the command would take it for one that holds none of them and ingest every
file again: the copy would hold every event twice.

The move prevents that. An index that verified is told which index it is a copy of
and the moment the command started to read that index. `trailgrep ingest` asks the
engine, and gives the copy what it remembered for the index it was copied from, up
to that moment. The first run for the new engine therefore reads only the files that
arrived since, and says "were ingested before" of the others. From then on the two
indexes have lists of their own. A file that you ingest into the new engine is not
taken to be in the old one: when you go back, the command reads it for the old
engine, once. An index that did not verify is told nothing.

Three things to know:

- **Where it is kept.** The built-in engine keeps it in the settings of the index, so
  it travels with the index and any data directory finds it. Quickwit has no place for
  it. For such an engine the command writes it into the data directory it runs with
  (`ingest.db`), where `trailgrep ingest` looks. Run the move with the data directory
  that `trailgrep ingest` uses. An ingest that runs with another data directory, on
  another machine for example, does not find it and reads every file again for the
  new engine.
- **Files ingested just before the move, from Quickwit.** Quickwit makes an event
  searchable up to one commit timeout after it accepted it (10 seconds unless the
  index says otherwise), and the move copies what a search finds. So a copy from
  Quickwit is taken to hold what was ingested up to one commit timeout before the
  move started. A file that was ingested later than that is read again for the new
  engine, where its events may then be twice. Wait one commit timeout after the last
  ingest before you start the move, and there is no such file. The built-in engine
  makes an event searchable at once and needs no wait.
- **Run the move again and it tells the index again.** After a move that copied the
  missing days, the copy is told the later moment, and the command does not send it
  what the move brought.

A copy of the folder of the built-in engine that you make with the file system (to
another disk, or back from a backup) is the same index for the command: it has the
same identity, which is in its settings, and nothing is read again. The command
cannot tell two such copies apart. If you ingest into both of them, use
`trailgrep engine move` to make the second one.

## Go back

The engine you moved from was not changed, so going back is the same two settings:

1. Stop the server.
2. Set `engine` and `engine_url` back to the old engine.
3. Start the server.

Events that arrived after the switch are only on the new engine. To bring them along,
run the move in the other direction for the indexes that changed. A day that holds more
events on the new engine than on the old one is reported as `differs`, so this needs
`--force`, which copies those indexes whole.

## The other way: start empty and read the logs again

The events in the engine are an index of the raw logs in your object storage, and the
index can be built again from them. In place of copying, you can:

1. Stop the server and change `engine` and `engine_url` to the new engine.
2. Start the server and create the indexes with the profiles and retention they had,
   with `trailgrep index create`.
3. Read the logs again with a [backfill](../ingestion/backfill.md) for each index rule
   and time range you want back.

Choose this when the raw logs are complete and you want the new engine to index them
from scratch, or when only a recent part of the data is worth having. It reads every
object again, so it takes longer and costs more requests to object storage than a copy.
It brings back only what can be read from object storage again. The built-in audit,
usage and detection indexes are not built from object storage, and neither is anything
that reached the engine another way: those come only with `trailgrep engine move`.

## What was run

On 25 December 2026 the command moved one index of 39,207 public CloudTrail events
from Quickwit to the built-in engine: verified, with equal totals and equal counts on
each of 17 days. Two queries then gave the same rows on both engines, with one
difference: a distinct count of `eventName` was 706 on Quickwit, which estimates, and
707 on the built-in engine, which counts. [The chunk engine](chunk-engine.md) shows
that run.

Not run: a move from the built-in engine to a real Quickwit node. That direction is
tested with stand-ins.

## Limits

- **Run once between two real engines, on one machine.** See "What was run": one index
  of 39,207 events, from Quickwit to the built-in engine. A move to a real Quickwit
  node, between machines, to a cluster of several nodes, or of an index with millions
  of events has not been performed. Try it with `--index` on a small index first.
- **It is not fast, and its speed was not measured.** The copy reads and writes one
  page of 2,000 events at a time, in one process. An index with tens of millions of
  events is better filled again from the bucket with a backfill.
- **The server must be stopped.** There is no way to copy while events arrive and end
  with a verified copy. The command sees that the engine in use changed and says so;
  it does not catch up with it.
- **A change after the last look is not seen.** No engine gives the command a view of
  an index that stands still while it is read. Between the second reading of a day and
  the last count of its index, one event that arrives on that day while another event
  of the same day is deleted changes no number the command looks at again. Any other
  change before the last count is reported.
- **Events are compared by their `_id` and time, not field by field.** A copy whose
  `_id` and time are right and whose other fields are not is taken for the same
  event. See "What it checks".
- **The comparison reads the engine in use a second time and the new engine once in
  full**, and both engines in full for an index that was moved before. What that
  costs in time was not measured.
- **One spelling of a timestamp is lost for bare search.** An engine stores a timestamp
  in a field as an instant and hands it back in UTC. A timestamp that was written
  another way, for example `2026-12-20T15:30:00+05:30`, is found on the new engine by a
  bare search for its UTC spelling, `2026-12-20T10:00:00Z`, and no longer by the spelling
  as it was written. Searches on the field itself are not affected.
- **An index with settings outside the four profiles** cannot be created again with
  the same settings and is reported as failed.
- A move that is interrupted leaves a partial index on the new engine. Run the command
  again; see "Run it again".
