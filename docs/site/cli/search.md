---
title: Search from the terminal
description: Run queries, follow new events with trailgrep tail, see which fields an index holds, export a result to a file, and manage indexes with their retention, legal hold and deletions.
order: 40
---

# Search from the terminal

These commands manage indexes and run queries. Use `query` for a quick look or to feed a
script, `fields` to learn what an index holds before you write a query, `export` to take
a result to a spreadsheet or another tool, and `tail` to watch events as they arrive.
The `index` commands also set how long an index keeps its events, put it under legal
hold, and delete the events that match a filter.

```bash
trailgrep query '@index=cloudtrail eventName=ConsoleLogin | stats count() as attempts by sourceIPAddress | sort -attempts' --start -12h
```

```text
SOURCEIPADDRESS  ATTEMPTS
203.0.113.50     5
198.51.100.9     2
198.51.100.7     1
3 rows, 8 matched, 0 scanned, 1 ms, searched cloudtrail
```

> **Note** The outputs on this page come from a test index of 26 invented CloudTrail
> events, with a stand-in for the search engine. Timings and sizes are not those of a
> real Quickwit node.

## trailgrep query

`query` runs one query and prints the result. Put the query in single quotes so that the
shell leaves the pipes and stars alone. The time range defaults to the last hour.

```query
@index=cloudtrail eventName=ConsoleLogin
| stats count() as attempts by sourceIPAddress
| sort -attempts
```

| Option | Meaning |
|---|---|
| `--start TIME` | Start of the time range. Default `-1h`. `all` means from the first event |
| `--end TIME` | End of the time range. Default `now` |
| `--index NAME` | Search this index only. A name or a pattern such as `aws-*`. Repeat it, or separate names with commas |
| `--limit N` | The most events to return. Default 100 |
| `--max-scan N` | The most events the query may read |
| `--format` | `table` (default), `json` or `csv` |

Without `--index` the query searches the indexes it names with `@index=`, or every index
you may read when it names none. With `--index` you can leave `@index=` out of the query:

```bash
trailgrep query 'eventName=ConsoleLogin | stats count() as attempts by sourceIPAddress | sort -attempts' --index cloudtrail --start all
```

```text
SOURCEIPADDRESS  ATTEMPTS
203.0.113.50     5
198.51.100.9     2
198.51.100.7     1
3 rows, 8 matched, 0 scanned, 1 ms, searched cloudtrail
```

An index that does not exist fails with status 1:

```text
trailgrep: There is no index named nosuch.
```

A query that returns events prints one row per event, newest first, with one column per
field. The last line counts what was returned, matched and read, and names the indexes
that were searched. When more events match than the limit, the last line and a note on
standard error say so:

```bash
trailgrep query '@index=cloudtrail eventName=ConsoleLogin' --start -12h --limit 3
```

```text
3 events, 8 matched, 3 scanned, 1 ms, more not shown, searched cloudtrail
```

```text
note: Only the first 3 events are shown; narrow the time range, add a filter or raise `limit`.
```

A query with `head` can stop before the events are counted: the index cannot answer
the filter alone, and `head` had its rows. The last line then says `at least 5 matched`
in place of `5 matched`, and `--format json` has `"matched": null` and `"at_least": 5`
in `meta`.

Event tables get wide. Pick the columns you want with the `table` stage, or use
`--format json`.

In `--format csv`, a heading or a value that a spreadsheet would run as a formula (it
starts with `=`, `+`, `-` or `@` and is not a number) gets a `'` in front, as in the
server's export. Use `--format json` when a program needs the values as they are.

`--format csv` prints a header line and one line per row, and nothing else, so it is
safe to redirect:

```bash
trailgrep query '@index=cloudtrail errorCode=AccessDenied | stats count() by userIdentity.userName' --start -12h --format csv
```

```text
userIdentity.userName,count
bob,3
```

`--json` (or `--format json`) prints the result object of the API: `columns` and `rows`
for a table, `events` for events, and `meta` with the counts and notes.

```bash
trailgrep query '@index=cloudtrail | stats count() by eventSource | sort -count | head 2' --start -12h --json
```

```json
{
  "columns": [
    "eventSource",
    "count"
  ],
  "rows": [
    [
      "ec2.amazonaws.com",
      10
    ],
    [
      "signin.amazonaws.com",
      8
    ]
  ],
  "events": null,
  "meta": {
    "exact": true,
    "pushdown": true,
    "approximate": false,
    "partial": false,
    "more": false,
    "matched": 26,
    "scanned": 0,
    "engine_queries": 3,
    "engine_ms": 0,
    "total_ms": 1,
    "notes": [],
    "indexes": [
      "cloudtrail"
    ]
  }
}
```

Pass `-` as the query to read it from standard input, which is handy for long queries
kept in files:

```bash
trailgrep query - --start -24h < hunt.query
```

A query that does not parse fails with status 1 and the parser's message, which names
the position:

```text
trailgrep: unknown stage `nosuchstage`; the stages are avg, count, countdistinct, dc, dedup, distinct_count, eval, fields, groupbycount, head, join, limit, lookup, max, median, min, mode, percentile, rare, rename, rex, sort, stats, stdev, sum, table, tail, timechart, top, var, where (at character 20)
```

## trailgrep fields

`fields` samples the newest events of an index and shows which fields they hold, how
many of the sampled events have each field, how many distinct values it has, and the
most common values.

```bash
trailgrep fields cloudtrail --start -12h
```

```text
FIELD                          TYPE    COVERAGE  DISTINCT  TOP VALUES
_index                         string  100%      1         cloudtrail (26)
_type                          string  100%      1         aws:cloudtrail (26)
awsRegion                      string  100%      1         us-east-1 (26)
eventName                      string  100%      10        DescribeInstances (9), ConsoleLogin (8), ListBuckets (2)
eventSource                    string  100%      7         ec2.amazonaws.com (10), signin.amazonaws.com (8), iam.amazonaws.com (3)
sourceIPAddress                string  100%      3         198.51.100.7 (11), 203.0.113.50 (11), 198.51.100.9 (4)
userIdentity.userName          string  100%      3         alice (11), bob (11), carol (4)
additionalEventData.MFAUsed    string  31%       2         No (6), Yes (2)
responseElements.ConsoleLogin  string  31%       2         Failure (5), Success (3)
errorCode                      string  15%       2         AccessDenied (3), UnauthorizedOperation (1)
20 fields from a sample of 26 events.
```

The output above is shortened to ten of the twenty fields. `--sample N` sets how many of
the newest events to look at (default 1000) and `--top N` how many values to show per
field (default 3). The numbers describe the sample, not the whole index.

## trailgrep export

`export` writes a query result to a file. The format follows the file name (`.csv`, or
`.jsonl` for JSON lines) unless you give `--format`.

```bash
trailgrep export '@index=cloudtrail eventName=ConsoleLogin' --start -12h --out logins.csv --fields _time,sourceIPAddress,userIdentity.userName
```

```text
Wrote 8 rows (363 B) to logins.csv.
```

The file starts like this:

```text
_time,sourceIPAddress,userIdentity.userName
2026-12-24T07:00:00Z,203.0.113.50,bob
2026-12-24T06:58:00Z,203.0.113.50,bob
2026-12-24T06:57:00Z,203.0.113.50,bob
```

| Option | Meaning |
|---|---|
| `--out FILE` | The file to write, or `-` for standard output. Required |
| `--start TIME`, `--end TIME` | The time range. Default the last hour. `--start all` means from the first event |
| `--index NAME` | Search this index only, as for `query` |
| `--format` | `csv` or `jsonl`. Default: by the file name, else `csv` |
| `--fields A,B` | The event fields to write, in order. Default: all |
| `--limit N` | The most rows to write. Default: the export cap of the server |

The file is written whole or not at all: a failed export leaves no half-written file
behind. That holds for an export the server breaks off part way, because it could not
read every matching event: the command ends with status 1 and nothing is written. When
the server says before the first row that the file is cut, at the row cap for one, the
file is written and a note on standard error says so. See
[Export a result](../query/saved-and-jobs.md#export-a-result).

A folder that does not exist is refused with status 2 before the query runs:

```text
trailgrep: --out: the folder nodir does not exist.
```

## trailgrep tail

`tail` follows the events that match a filter. It prints the newest matching events
first, then each new one as soon as it can be searched, until you press Ctrl-C.

```bash
trailgrep tail 'eventName=ConsoleLogin' --index cloudtrail --last 2
```

```text
2026-12-24T09:51:00Z  cloudtrail  aws:cloudtrail  eventName=ConsoleLogin sourceIPAddress=198.51.100.9 userIdentity.userName=carol
2026-12-24T09:52:00Z  cloudtrail  aws:cloudtrail  eventName=ConsoleLogin sourceIPAddress=198.51.100.9 userIdentity.userName=carol
2026-12-24T10:00:05Z  cloudtrail  aws:cloudtrail  eventName=ConsoleLogin sourceIPAddress=203.0.113.50 userIdentity.userName=bob
2026-12-24T10:00:25Z  cloudtrail  aws:cloudtrail  eventName=ConsoleLogin sourceIPAddress=203.0.113.50 userIdentity.userName=bob
```

```text
note: Stopped after 4 events.
```

Each line holds the time of the event, its index, its source type, and then its fields
as `name=value`. The first two lines above were already there when the command started;
the other two arrived while it ran. Ctrl-C ends the command with status 0.

| Argument or option | Meaning |
|---|---|
| `<filter>` | Which events, in quotes. `'*'` matches every event |
| `--index NAME` | Follow this index only, as for `query` |
| `--last N` | Show this many of the newest events first. Default 10, `0` for none, at most 500 |
| `--start TIME` | Leave out events whose own time is older than this |
| `--fields A,B` | Print only the values of these fields, in order |
| `--count N` | Stop after this many events |
| `--for DURATION` | Stop after this long: seconds, or `30s`, `5m`, `1h` |

`--fields` gives one short line per event, and `--count` or `--for` ends the command
without Ctrl-C, which is what a script needs:

```bash
trailgrep tail 'eventName=ConsoleLogin' --index cloudtrail --last 0 --fields _time,sourceIPAddress,userIdentity.userName --count 1
```

```text
2026-12-24T10:00:45Z  203.0.113.50  bob
```

```text
note: Stopped after 1 event (--count).
```

`--json` prints each event as one JSON object on one line.

The filter has no stages. A query with a `|` is refused with status 1, because an
aggregation has no meaning on events that keep arriving:

```text
trailgrep: Live tail shows events as they arrive, so it takes a filter only: no stages after a |, no subquery and no let. Remove everything from the first | on, or run the whole query as a search (trailgrep query), which aggregates.
```

An event appears some seconds after it was ingested, when the search engine has made it
searchable. `tail` does not show an event sooner than a query would find it.

The command asks the server again and again (`POST /v1/query/tail`) and waits between
two requests for as long as the server says: two seconds, or less when more events are
already waiting. It holds no connection open in between.

> **Note** The runs above used a stand-in for the search engine and for the clock: the
> test added the new events between two requests. `tail` was not run against a real
> Quickwit node, so the delay you will see there was not measured.

## trailgrep index

An index holds events. Most indexes are created for you by `ingest` or by an index rule;
these commands are for looking at them and for the cases where you want control.

```bash
trailgrep index create app
```

```text
Created the index app (profile lean).
```

| Command | What it does |
|---|---|
| `trailgrep index list` | Lists the indexes with their event count, size, profile, retention and time span |
| `trailgrep index create <name>` | Creates an index. `--profile full`, `lean`, `compact` or `slim`, `--retention-days N`, `--description TEXT` |
| `trailgrep index describe <name>` | Shows one index, including its source types |
| `trailgrep index delete <name>` | Deletes the index and every event in it |

> **Warning** `index delete` cannot be undone. On a terminal it asks you to type the
> name of the index. In a script pass `--yes`; without it and without a terminal the
> command refuses with status 2.

```bash
trailgrep index delete app --yes
```

```text
Deleted the index app.
```

`trailgrep indexes` is accepted as another spelling of `trailgrep index`.

### Retention

`index retention` shows how long an index keeps its events, and `--days N` or
`--forever` changes it.

```bash
trailgrep index retention cloudtrail
```

```text
index          cloudtrail
retention      kept for ever
in the engine  -
applied        -
legal hold     no
```

A longer period removes nothing and is applied at once. A shorter period makes the
search engine remove every event that is older, which cannot be undone. On a terminal
the command asks you to type the name of the index. In a script pass `--yes`; without it
the command refuses with status 2:

```text
trailgrep: A retention period of 90 days is shorter than the one in force (keep for ever), so the search engine will remove every event older than that. This cannot be undone. Pass --yes to go ahead.
```

```bash
trailgrep index retention cloudtrail --days 90 --yes
```

```text
The index cloudtrail keeps its events for 90 days.
```

### Legal hold

`index hold` puts an index under legal hold. While the hold is on, retention removes
nothing, and neither the index nor any event in it can be deleted. A hold does not end
by itself: `--until` is only the date on which someone should look at it again.

```bash
trailgrep index hold cloudtrail --reason 'Preserve for matter M-42' --reference M-42 --until 2027-06-30
```

```text
The index cloudtrail is under legal hold, to review on 2027-06-30T00:00:00Z. Nothing in it is removed or can be deleted until the hold is released.
```

`index holds` lists the indexes under hold:

```bash
trailgrep index holds
```

```text
INDEX       SINCE                 BY      REFERENCE  REVIEW ON             REASON
cloudtrail  2026-12-24T10:00:00Z  system  M-42       2027-06-30T00:00:00Z  Preserve for matter M-42
```

A deletion is refused while the hold is on, with status 1:

```text
trailgrep: The index cloudtrail is under legal hold since 2026-12-24T10:00:00Z, so it cannot be deleted. Release the hold first (trailgrep index release cloudtrail --reason TEXT) if it no longer applies.
```

`index release` ends the hold. The retention period applies again from then on, so
events older than it are removed.

```bash
trailgrep index release cloudtrail --reason 'Matter M-42 closed'
```

```text
Released the legal hold of cloudtrail. Events older than 90 days are removed again.
```

Both commands need `--reason`. The reason, the reference and who ran the command go to
the audit log.

### Delete matching events

`index delete-events` deletes the events of one index that match a filter, for example
everything about one person after an erasure request. Start with `--dry-run`, which
counts the matching events, shows up to five of them, and deletes nothing:

```bash
trailgrep index delete-events cloudtrail --query 'userIdentity.userName=carol' --start -12h --dry-run
```

```text
4 events of cloudtrail match userIdentity.userName=carol between 2026-12-23T22:00:00Z and 2026-12-24T10:00:01Z.
```

A table of the sample events follows that line, and then:

```text
Nothing was deleted (--dry-run).
```

| Argument or option | Meaning |
|---|---|
| `<name>` | The name of the index |
| `--query FILTER` | Which events: a filter with no stages. Required |
| `--start TIME`, `--end TIME` | The time range. `--start all` means from the first event. `--end` defaults to now |
| `--reason TEXT` | Why, for the audit log. Needed to delete |
| `--dry-run` | Count the matching events and delete nothing |
| `--yes` | Do not ask for confirmation |

Without `--dry-run` the command shows the same count and sample, and then asks. On a
terminal you type the name of the index. In a script pass `--yes`; without it and
without a terminal the command refuses with status 2:

```text
trailgrep: Deleting 4 events from cloudtrail cannot be undone. Pass --yes to delete them.
```

```bash
trailgrep index delete-events cloudtrail --query 'userIdentity.userName=carol' --start -12h --reason 'Erasure request ER-7' --yes
```

```text
Deleted 4 events from cloudtrail: request del_01makqwh80xqv9jjgzm8v9trpk (pending).
The events are hidden from every query now. The search engine removes them from storage when it next rewrites the splits that hold them; until then the request is pending.
Follow it with: trailgrep index deletions cloudtrail --id del_01makqwh80xqv9jjgzm8v9trpk
```

The command deletes exactly the number of events it showed you. If a different number
matches by the time you confirm, the server refuses with status 1 and deletes nothing;
run the command again.

> **Warning** A deletion cannot be undone. The events stop showing in every query at
> once, but they stay in storage until the search engine rewrites the files that hold
> them. Copies of an event inside alerts and cases are not removed; the command says so
> when it finds any.

`index deletions` lists the deletions of an index and whether the engine has applied
them. `--id` shows one of them with its reason:

```bash
trailgrep index deletions cloudtrail
```

```text
ID                              STATE    EVENTS  QUERY                        FROM                  TO                    BY      REQUESTED             APPLIED
del_01makqwh80xqv9jjgzm8v9trpk  pending  4       userIdentity.userName=carol  2026-12-23T22:00:00Z  2026-12-24T10:00:01Z  system  2026-12-24T10:00:00Z  -
```

Retention, legal hold and deleting events change an index. Among the built-in roles
only `admin` may do that. [Data lifecycle](../admin/data-lifecycle.md) explains each of
them in full, and the [ingest budget](admin.md#trailgrep-usage) is on the administration
page.

> **Note** With the stand-in engine a deletion stays `pending`: nothing rewrites the
> files. How long a real Quickwit node takes to apply a deletion was not measured.

## Related

- [Query syntax](../query/index.md) and the [cheat sheet](../query/cheat-sheet.md).
- [Index profiles](../ingestion/index-profiles.md) explains `full`, `lean`, `compact` and
  `slim`.
- [Data lifecycle](../admin/data-lifecycle.md) covers retention, legal hold, deleting
  events and the ingest budget.
- [The Python SDK](../sdk/index.md) runs the same queries from a script.
- [Command reference](reference.md) lists every option.
