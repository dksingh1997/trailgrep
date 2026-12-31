---
title: Command reference
description: Look up every trailgrep command with its arguments, options and exit status.
order: 90
---

# Command reference

This page lists every command of `trailgrep` with its arguments and options. It is
generated from the command's own help text by `python3 -m trailgrep.cli.docgen`, so it
matches what `trailgrep <command> --help` prints. Do not edit it by hand.

For how the command finds a server or a data directory, the output formats and the exit
status, see [the command line overview](index.md).

## Global options

Every command takes these, before or after the command name.

| Option | Meaning |
|---|---|
| `--data-dir DIR` | The data directory (env TRAILGREP_DATA_DIR, default ./trailgrep-data) |
| `--engine NAME` | Which search engine to use: chunk (Trailgrep's own, which needs no service), quickwit or package.module:Class (env TRAILGREP_ENGINE, default chunk) |
| `--engine-url URL` | Where the search engine is (env TRAILGREP_ENGINE_URL): for the chunk engine its folder (default: chunks in the data directory, trailgrep-data/chunks with the default one) or a bucket such as s3://bucket/prefix; for quickwit the URL it listens at (default: its usual address on this machine) |
| `--api-url URL` | Talk to a running server instead of opening the data directory (env TRAILGREP_API_URL) |
| `--api-key KEY` | The API key to send with --api-url (env TRAILGREP_API_KEY) |
| `--json` | Print machine-readable JSON |
| `--debug` | Show a traceback and the server's log lines when something fails |

Exit status: 0 success, 1 failure, 2 bad usage, 3 validation or test failures (rules validate, rules test, doctor).

# trailgrep 

Trailgrep: a data lake for security events, with search and detection on logs in object storage. Commands work on the data directory in this process, or through a running server when --api-url is given.

## trailgrep serve

Run the API, the web app, the ingest workers and the detection scheduler in one process.

```text
trailgrep serve [--listen HOST:PORT] [--failover] [--no-workers]
```

| Argument or option | Meaning |
|---|---|
| `--listen HOST:PORT` | The address to bind (default 127.0.0.1:8280) |
| `--failover` | Wait for exclusive ownership of the local data directory before opening the server (use on both peers) |
| `--no-workers` | Serve the API and the web app only: no ingest workers, no detection scheduler, no housekeeping |

The server reads the same TRAILGREP_* settings as `trailgrep config show` prints. Stop it with Ctrl-C.

## trailgrep doctor

Check Python, the engine, the data directory and object storage access; print fixes.

```text
trailgrep doctor
```

Exit status 3 when a check fails.

## trailgrep demo

Generate sample logs, ingest them, load the starter rules, print the URL.

```text
trailgrep demo [--size SIZE] [--remove]
```

| Argument or option | Meaning |
|---|---|
| `--size SIZE` | About how much raw log data to generate, for example 50MB or 1GB (default 200MB); one event is counted as 1 kB |
| `--remove` | Take the demo data out again instead of loading it |

The sample data describes a made-up company. It needs the search engine to be running. With --api-url the server loads the data and this command waits for it.

## trailgrep sources

Built-in source types and their setup notes.

### trailgrep sources list

List the source types.

```text
trailgrep sources list [--category NAME]
```

| Argument or option | Meaning |
|---|---|
| `--category NAME` | Only this category: cloud, identity, code, endpoint, network, saas or custom |

### trailgrep sources show

Show one source type: how it arrives, its format and its setup notes.

```text
trailgrep sources show <type>
```

| Argument or option | Meaning |
|---|---|
| `<type>` | A source type id, for example aws:cloudtrail |

With --api-url the entry comes from the server's catalogue and lists the ways to connect the source there.

## trailgrep ingest

Read log files, parse, normalize and index them.

```text
trailgrep ingest <path> --source TYPE --index NAME [--profile full|lean|compact|slim] [--watch] [--interval SECONDS] [--workers N] [--all-files] [--retry-failed]
```

| Argument or option | Meaning |
|---|---|
| `<path>` | A file, a folder, or a URL: s3://bucket/prefix, gs://bucket/prefix, az://container/prefix, file:///folder |
| `--source TYPE` | The source type of the files, for example aws:cloudtrail. Required. |
| `--index NAME` | The index to write to; it is created when missing. Required. |
| `--profile full\|lean\|compact\|slim` | The profile of an index this command creates (default lean) |
| `--watch` | Keep running and ingest new files as they arrive |
| `--interval SECONDS` | With --watch, how often to look for new files (default 10) |
| `--workers N` | Processes that parse and send files (default 1) |
| `--all-files` | Ingest every file under the path, also files whose names do not look like this source type |
| `--retry-failed` | Read again the files that were given up after they failed several times |

Files that were ingested before are skipped, so the command can be run again after new files arrive or after a failure.

## trailgrep backfill

Index older objects for an index rule.

### trailgrep backfill start

Start a backfill of the objects an index rule matches.

```text
trailgrep backfill start --rule ID [--from TIME] [--to TIME]
```

| Argument or option | Meaning |
|---|---|
| `--rule ID` | The index rule. Required. |
| `--from TIME` | Only objects last modified at or after this time: RFC 3339, epoch seconds, now, or an offset such as -15m, -24h, -7d, -2w, -1y |
| `--to TIME` | Only objects last modified before this time |

### trailgrep backfill status

Show the backfills, or one backfill with its progress.

```text
trailgrep backfill status [<id>]
```

| Argument or option | Meaning |
|---|---|
| `[<id>]` | A backfill id (default: list all) |

### trailgrep backfill cancel

Cancel a backfill.

```text
trailgrep backfill cancel <id>
```

| Argument or option | Meaning |
|---|---|
| `<id>` | The id of the backfill |

## trailgrep collect

Run collectors.

### trailgrep collect run

Run the due work of every connection once: pull collectors, new files and pending backfills. The server does this on a schedule.

```text
trailgrep collect run [--rule ID]
```

| Argument or option | Meaning |
|---|---|
| `--rule ID` | Only the connection that uses this collect rule or index rule |

This command works on the data directory. Do not run it while a server uses the same data directory: the server already does this.

## trailgrep connections

Manage source connections.

### trailgrep connections list

List the connections.

```text
trailgrep connections list [--source-type TYPE] [--status STATUS]
```

| Argument or option | Meaning |
|---|---|
| `--source-type TYPE` | Only this source type |
| `--status STATUS` | Only this health: healthy, delayed, quiet, failing, paused or waiting |

### trailgrep connections show

Show one connection with its health.

```text
trailgrep connections show <id>
```

| Argument or option | Meaning |
|---|---|
| `<id>` | The id of the connection |

### trailgrep connections test

Run the access checks of a saved connection.

```text
trailgrep connections test <id>
```

| Argument or option | Meaning |
|---|---|
| `<id>` | The id of the connection |

### trailgrep connections pause

Pause a connection.

```text
trailgrep connections pause <id>
```

| Argument or option | Meaning |
|---|---|
| `<id>` | The id of the connection |

### trailgrep connections resume

Resume a connection.

```text
trailgrep connections resume <id>
```

| Argument or option | Meaning |
|---|---|
| `<id>` | The id of the connection |

### trailgrep connections rejects

Show the records a connection could not use.

```text
trailgrep connections rejects <id> [--reason CODE] [--limit N] [--clear] [--yes]
```

| Argument or option | Meaning |
|---|---|
| `<id>` | The id of the connection |
| `--reason CODE` | Only this reason, for example invalid_json |
| `--limit N` | The most entries to show, newest first (default 50, at most 500) |
| `--clear` | Drop the kept records instead of showing them |
| `--yes` | With --clear, do not ask for confirmation |

A record that cannot be read is counted and the rest is ingested. The last such records are kept for seven days, at most 500 for a connection and at most 4 KB of each, so that you can see what is wrong with them.

## trailgrep intake

The ways to send logs in, and the syslog listeners.

### trailgrep intake endpoints

List the front doors, or print the settings to paste into a forwarder.

```text
trailgrep intake endpoints [--connection ID] [--listener ID] [--tool curl|filebeat|fluent-bit|logstash|otel|rsyslog|syslog-ng|vector] [--door elastic|hec|http|otlp|syslog]
```

| Argument or option | Meaning |
|---|---|
| `--connection ID` | Fill the receiver of this push connection into the URLs |
| `--listener ID` | Fill the port and protocol of this syslog listener into the syslog settings |
| `--tool curl\|filebeat\|fluent-bit\|logstash\|otel\|rsyslog\|syslog-ng\|vector` | Print the settings for this forwarder: curl, filebeat, fluent-bit, logstash, otel, rsyslog, syslog-ng, vector |
| `--door elastic\|hec\|http\|otlp\|syslog` | With --tool, only this door: elastic, hec, http, otlp, syslog (default: every door the forwarder can use) |

With --tool only the settings are printed on standard output. Replace <token> with the token of the connection: it was shown once, when the connection was created.

### trailgrep intake listeners

Manage the syslog listeners.

#### trailgrep intake listeners list

List the syslog listeners with their status and counters.

```text
trailgrep intake listeners list
```

#### trailgrep intake listeners add

Open a syslog port for a push connection.

```text
trailgrep intake listeners add <name> --connection ID --port N [--protocol udp|tcp|tls] [--host ADDRESS] [--allow CIDR] [--tls-cert FILE] [--tls-key FILE] [--disabled]
```

| Argument or option | Meaning |
|---|---|
| `<name>` | A name for the listener |
| `--connection ID` | The push connection whose receiver takes the lines. Required. |
| `--port N` | The port to listen on, for example 5514. Required. |
| `--protocol udp\|tcp\|tls` | Udp, tcp or tls (default tcp) |
| `--host ADDRESS` | The address of the server to bind (default 0.0.0.0, every IPv4 address) |
| `--allow CIDR` | Accept only senders in this block, for example 10.0.0.0/8; repeat for more (default: every sender) |
| `--tls-cert FILE` | With --protocol tls: the PEM file on the server with the certificate and its intermediates |
| `--tls-key FILE` | With --protocol tls: the PEM file on the server with the private key |
| `--disabled` | Store the listener without opening the port |

Every line the port takes is ingested as that connection, so the connection's source type decides how a line is parsed. A port below 1024 needs TRAILGREP_INTAKE_ALLOW_LOW_PORTS on the server.

#### trailgrep intake listeners enable

Open the port of a listener that is disabled.

```text
trailgrep intake listeners enable <id>
```

| Argument or option | Meaning |
|---|---|
| `<id>` | The id of the listener |

#### trailgrep intake listeners disable

Close the port of a listener and keep its settings.

```text
trailgrep intake listeners disable <id>
```

| Argument or option | Meaning |
|---|---|
| `<id>` | The id of the listener |

#### trailgrep intake listeners remove

Delete a listener and close its port.

```text
trailgrep intake listeners remove <id>
```

| Argument or option | Meaning |
|---|---|
| `<id>` | The id of the listener |

## trailgrep index

Manage indexes.

### trailgrep index list

List the indexes with their size and time span.

```text
trailgrep index list
```

### trailgrep index create

Create an index.

```text
trailgrep index create <name> [--profile full|lean|compact|slim] [--retention-days N] [--description TEXT]
```

| Argument or option | Meaning |
|---|---|
| `<name>` | Lower-case letters, digits and hyphens |
| `--profile full\|lean\|compact\|slim` | What gets indexed: full indexes the tokens of every field; lean, compact and slim are each smaller and answer fewer queries without a row check (default lean) |
| `--retention-days N` | Delete events older than this many days (default: keep them) |
| `--description TEXT` | What the index is for |

### trailgrep index describe

Show one index: events, size, time span, retention, source types.

```text
trailgrep index describe <name>
```

| Argument or option | Meaning |
|---|---|
| `<name>` | The name of the index |

### trailgrep index delete

Delete an index and every event in it. This cannot be undone.

```text
trailgrep index delete <name> [--yes]
```

| Argument or option | Meaning |
|---|---|
| `<name>` | The name of the index |
| `--yes` | Do not ask for confirmation |

### trailgrep index retention

Show or set how long an index keeps its events.

```text
trailgrep index retention <name> [--days N] [--forever] [--yes]
```

| Argument or option | Meaning |
|---|---|
| `<name>` | The name of the index |
| `--days N` | Keep events for this many days |
| `--forever` | Keep events for ever |
| `--yes` | Do not ask before a shorter period removes events |

Without --days or --forever the command shows the retention. A shorter period removes the events that are older, which cannot be undone, so it asks first.

### trailgrep index hold

Put an index under legal hold: nothing in it is removed or deleted.

```text
trailgrep index hold <name> --reason TEXT [--reference TEXT] [--until DATE]
```

| Argument or option | Meaning |
|---|---|
| `<name>` | The name of the index |
| `--reason TEXT` | Why, in a sentence, for the audit log. Required. |
| `--reference TEXT` | A case or matter number |
| `--until DATE` | A date to review the hold on, for example 2027-06-30 (or a time, as --start takes it); the hold stays on after it |

While the hold is on, retention removes nothing and the index and its events cannot be deleted. It does not end by itself.

### trailgrep index release

Release the legal hold of an index.

```text
trailgrep index release <name> --reason TEXT
```

| Argument or option | Meaning |
|---|---|
| `<name>` | The name of the index |
| `--reason TEXT` | Why, in a sentence, for the audit log. Required. |

The retention period applies again, so events older than it are removed.

### trailgrep index holds

List the indexes under legal hold.

```text
trailgrep index holds
```

### trailgrep index delete-events

Delete the events of an index that match a filter. This cannot be undone.

```text
trailgrep index delete-events <name> --query FILTER [--start TIME] [--end TIME] [--reason TEXT] [--dry-run] [--yes]
```

| Argument or option | Meaning |
|---|---|
| `<name>` | The name of the index |
| `--query FILTER` | Which events: a filter with no stages, for example 'user.email="alice@example.com"'. Required. |
| `--start TIME` | Start of the time range, or all: RFC 3339, epoch seconds, now, or an offset such as -15m, -24h, -7d, -2w, -1y |
| `--end TIME` | End of the time range (default now) |
| `--reason TEXT` | Why, in a sentence, for the audit log; needed to delete |
| `--dry-run` | Count the matching events and delete nothing |
| `--yes` | Do not ask for confirmation |

The command first counts the matching events and shows five of them. --dry-run stops there. A deletion hides the events from every query at once; the search engine removes them from storage later, when it next rewrites the splits that hold them.

### trailgrep index deletions

List the deletions of an index and whether the engine has applied them.

```text
trailgrep index deletions <name> [--id ID]
```

| Argument or option | Meaning |
|---|---|
| `<name>` | The name of the index |
| `--id ID` | Show this deletion only |

## trailgrep query

Run a query.

```text
trailgrep query <query> [--start TIME] [--end TIME] [--index NAME] [--limit N] [--max-scan N] [--format table|json|csv]
```

| Argument or option | Meaning |
|---|---|
| `<query>` | The query text, in quotes |
| `--start TIME` | Start of the time range (default -1h): RFC 3339, epoch seconds, now, or an offset such as -15m, -24h, -7d, -2w, -1y; or all, from the first event |
| `--end TIME` | End of the time range (default now) |
| `--index NAME` | Search this index only: a name or a pattern such as aws-*; repeat it or separate names with commas (default: the indexes the query names, else every index you may read) |
| `--limit N` | The most events to return (default 100) |
| `--max-scan N` | The most events the query may read |
| `--format table\|json\|csv` | The output format: table (default), json or csv |

Pass - as the query to read it from standard input.

## trailgrep fields

Show the most common fields in an index.

```text
trailgrep fields <index> [--start TIME] [--end TIME] [--sample N] [--top N]
```

| Argument or option | Meaning |
|---|---|
| `<index>` | The name of the index |
| `--start TIME` | Start of the time range (default -1h): RFC 3339, epoch seconds, now, or an offset such as -15m, -24h, -7d, -2w, -1y |
| `--end TIME` | End of the time range (default now) |
| `--sample N` | How many of the newest events to look at (default 1000) |
| `--top N` | How many values to show per field (default 3) |

## trailgrep export

Write a query result to a file.

```text
trailgrep export <query> --out FILE [--start TIME] [--end TIME] [--index NAME] [--format csv|jsonl] [--fields A,B] [--limit N]
```

| Argument or option | Meaning |
|---|---|
| `<query>` | The query text, in quotes |
| `--out FILE` | The file to write, or - for standard output. Required. |
| `--start TIME` | Start of the time range (default -1h): RFC 3339, epoch seconds, now, or an offset such as -15m, -24h, -7d, -2w, -1y; or all, from the first event |
| `--end TIME` | End of the time range (default now) |
| `--index NAME` | Search this index only: a name or a pattern such as aws-*; repeat it or separate names with commas (default: the indexes the query names, else every index you may read) |
| `--format csv\|jsonl` | The file format: csv or jsonl (default: by the file name, else csv) |
| `--fields A,B` | The event fields to write, in order (default: all) |
| `--limit N` | The most rows to write (default: the server's export cap) |

The file is written whole or not at all. Use --out - for standard output.

## trailgrep tail

Follow the events that match a filter as they arrive.

```text
trailgrep tail <filter> [--index NAME] [--last N] [--start TIME] [--fields A,B] [--count N] [--for DURATION]
```

| Argument or option | Meaning |
|---|---|
| `<filter>` | Which events, in quotes; '*' for every event |
| `--index NAME` | Search this index only: a name or a pattern such as aws-*; repeat it or separate names with commas (default: the indexes the query names, else every index you may read) |
| `--last N` | Show this many of the newest events first (default 10, 0 for none, at most 500) |
| `--start TIME` | Leave out events whose own time is older than this: RFC 3339, epoch seconds, now, or an offset such as -15m, -24h, -7d, -2w, -1y |
| `--fields A,B` | The event fields to print, in order (default: all) |
| `--count N` | Stop after this many events |
| `--for DURATION` | Stop after this long: seconds, or 30s, 5m, 1h |

The filter has no stages: nothing after a |. Events appear some seconds after they were ingested, when the search engine has made them searchable. Stop with Ctrl-C.

## trailgrep rules

Check, test and manage detection rules.

### trailgrep rules validate

Check rule YAML files against the schema and parse their queries.

```text
trailgrep rules validate <paths> ... [--strict]
```

| Argument or option | Meaning |
|---|---|
| `<paths> ...` | Rule files or folders of rule files |
| `--strict` | Also require what a shipped pack needs: a test that expects an alert and one that expects none |

Exit status 3 when a file is not valid.

### trailgrep rules test

Run the inline tests of each rule.

```text
trailgrep rules test <paths> ... [--quiet] [--strict]
```

| Argument or option | Meaning |
|---|---|
| `<paths> ...` | Rule files or folders of rule files |
| `--quiet` | Do not list the tests that pass |
| `--strict` | Also require a test that expects an alert and one that expects none |

Exit status 3 when a test fails or a file is not valid.

### trailgrep rules list

List the stored rules.

```text
trailgrep rules list [--status active|staging|paused] [--severity info|low|medium|high|critical] [--tag TAG]
```

| Argument or option | Meaning |
|---|---|
| `--status active\|staging\|paused` | Only rules in this status |
| `--severity info\|low\|medium\|high\|critical` | Only this severity |
| `--tag TAG` | Only rules that carry this tag |

### trailgrep rules sync

Replace the synced rules with the rule files of a folder or a git repository.

```text
trailgrep rules sync <source> [--dry-run] [--no-prune] [--ref NAME]
```

| Argument or option | Meaning |
|---|---|
| `<source>` | A folder, a zip or tar archive, or a git URL |
| `--dry-run` | Report what would change and change nothing |
| `--no-prune` | Keep rules an earlier sync created that are gone now |
| `--ref NAME` | With a git URL: the branch or tag |

All or nothing: one invalid file or failing test refuses the whole sync. Rules made by hand are never removed.

### trailgrep rules enable

Make a rule active. Its inline tests must pass.

```text
trailgrep rules enable <id>
```

| Argument or option | Meaning |
|---|---|
| `<id>` | The id of the rule |

### trailgrep rules disable

Pause a rule.

```text
trailgrep rules disable <id>
```

| Argument or option | Meaning |
|---|---|
| `<id>` | The id of the rule |

### trailgrep rules import-sigma

Convert Sigma rules to Trailgrep rules.

```text
trailgrep rules import-sigma <paths> ... [--out DIR] [--force] [--source-type TYPE]
```

| Argument or option | Meaning |
|---|---|
| `<paths> ...` | Sigma rule files, folders or zip archives |
| `--out DIR` | Write each converted rule into this folder, in a file named after the id of the rule |
| `--force` | With --out, replace rule files that already exist |
| `--source-type TYPE` | The source type to give the converted rules |

Without --out the converted rules are printed. Exit status 1 when a rule was refused, kept or needs a check.

### trailgrep rules backtest

Run a rule over history and report what it would have raised.

```text
trailgrep rules backtest <path> --start TIME --end TIME
```

| Argument or option | Meaning |
|---|---|
| `<path>` | A rule file, or the id of a stored rule |
| `--start TIME` | Start of the range: RFC 3339, epoch seconds, now, or an offset such as -15m, -24h, -7d, -2w, -1y. Required. |
| `--end TIME` | End of the range. Required. |

### trailgrep rules backtest-all

Check past data against many rules and list the ones that would have fired.

```text
trailgrep rules backtest-all [--start TIME] [--end TIME] [--rule ID] [--pack ID] [--source-type TYPE] [--severity info|low|medium|high|critical] [--status active|staging|paused] [--index NAME] [--max-rules N] [--step DURATION] [--open-alerts] [--notify] [--yes] [--wait SECONDS] [--job ID] [--cancel] [--list] [--all]
```

| Argument or option | Meaning |
|---|---|
| `--start TIME` | Start of the range (default -7d): RFC 3339, epoch seconds, now, or an offset such as -15m, -24h, -7d, -2w, -1y |
| `--end TIME` | End of the range (default now) |
| `--rule ID` | Check this rule; repeat for more |
| `--pack ID` | Check the rules installed from this pack; repeat for more |
| `--source-type TYPE` | Check the rules for this source type, for example aws:cloudtrail; repeat for more |
| `--severity info\|low\|medium\|high\|critical` | Check the rules of this severity; repeat for more |
| `--status active\|staging\|paused` | Which rules to check when none is named (default active) |
| `--index NAME` | Read this index instead of the ones each rule names, for example the index that holds a backfill |
| `--max-rules N` | Check at most this many rules; a note says how many were left out |
| `--step DURATION` | Evaluate this often, for example 15m, instead of each rule's own interval |
| `--open-alerts` | Open real alerts for what active rules would have raised; needs alerts:write and a role whose data scope is not limited |
| `--notify` | With --open-alerts, also send the opened alerts to the sinks |
| `--yes` | With --open-alerts, do not ask for confirmation |
| `--wait SECONDS` | How long to wait for the result (default 600); 0 starts the check on the server and prints its id |
| `--job ID` | Show a check that was started earlier, instead of starting one |
| `--cancel` | With --job, stop that check |
| `--list` | List the checks that are kept, newest first, instead of starting one |
| `--all` | List every rule that was checked, also the quiet ones |

With no selection, every active rule is checked. Nothing is written unless --open-alerts is given. Exit status 1 when the check failed or did not finish within --wait.

## trailgrep packs

Rule packs shipped with Trailgrep.

### trailgrep packs list

List the packs and what is installed.

```text
trailgrep packs list
```

### trailgrep packs install

Install or upgrade a pack.

```text
trailgrep packs install <id> [--status staging|active|paused] [--force]
```

| Argument or option | Meaning |
|---|---|
| `<id>` | The id of the pack, as `trailgrep packs list` shows it |
| `--status staging\|active\|paused` | The status new rules start in (default staging) |
| `--force` | Replace rules that were edited here with the shipped ones |

## trailgrep alerts

Read alerts.

### trailgrep alerts list

List alerts, newest first.

```text
trailgrep alerts list [--since TIME] [--severity info|low|medium|high|critical] [--status open|acknowledged|closed] [--rule ID] [--limit N]
```

| Argument or option | Meaning |
|---|---|
| `--since TIME` | Only alerts raised at or after this time (default -24h): RFC 3339, epoch seconds, now, or an offset such as -15m, -24h, -7d, -2w, -1y |
| `--severity info\|low\|medium\|high\|critical` | Only this severity; repeat for more than one |
| `--status open\|acknowledged\|closed` | Only this status; repeat for more than one |
| `--rule ID` | Only alerts of this rule |
| `--limit N` | The most alerts to list (default 100) |

### trailgrep alerts show

Show one alert: why it fired and a sample of its events.

```text
trailgrep alerts show <id>
```

| Argument or option | Meaning |
|---|---|
| `<id>` | The id of the alert |

## trailgrep cases

Read cases.

### trailgrep cases list

List cases, newest first.

```text
trailgrep cases list [--status open|in_progress|resolved] [--limit N]
```

| Argument or option | Meaning |
|---|---|
| `--status open\|in_progress\|resolved` | Only cases in this status; repeat for more than one |
| `--limit N` | The most cases to list (default 100) |

### trailgrep cases show

Show one case with its alerts, tasks and notes.

```text
trailgrep cases show <id>
```

| Argument or option | Meaning |
|---|---|
| `<id>` | The id of the case |

### trailgrep cases metrics

Show case figures: opened, resolved, open now and time to resolve.

```text
trailgrep cases metrics [--start TIME] [--end TIME]
```

| Argument or option | Meaning |
|---|---|
| `--start TIME` | Start of the period (default: 30 days before the end): RFC 3339, epoch seconds, now, or an offset such as -15m, -24h, -7d, -2w, -1y; or all, from the first case |
| `--end TIME` | End of the period (default now) |

Only the cases you may see are counted.

## trailgrep sinks

Manage alert destinations.

### trailgrep sinks list

List the alert destinations and their health.

```text
trailgrep sinks list
```

### trailgrep sinks test

Send a marked test alert through a destination.

```text
trailgrep sinks test <id>
```

| Argument or option | Meaning |
|---|---|
| `<id>` | The id of the sink |

Exit status 1 when the test message was not delivered.

## trailgrep lookup

Manage lookup tables.

### trailgrep lookup put

Create a lookup table, or replace its content, from a file.

```text
trailgrep lookup put <name> <file> [--key-column NAME] [--key-type exact|ci|cidr] [--description TEXT]
```

| Argument or option | Meaning |
|---|---|
| `<name>` | The table name, as queries write it |
| `<file>` | A .csv, .jsonl, .json or .mmdb file |
| `--key-column NAME` | The column rows are looked up by (default: the first) |
| `--key-type exact\|ci\|cidr` | How keys match: exact, ci (ignore case) or cidr (networks) |
| `--description TEXT` | What the table is for |

The version before is kept, so a wrong upload can be rolled back.

### trailgrep lookup list

List the lookup tables.

```text
trailgrep lookup list
```

### trailgrep lookup rm

Delete a lookup table.

```text
trailgrep lookup rm <name> [--force]
```

| Argument or option | Meaning |
|---|---|
| `<name>` | The name of the lookup table |
| `--force` | Delete the table even when a rule uses it |

## trailgrep feeds

Manage threat-intelligence feeds.

### trailgrep feeds list

List the threat feeds with their status and indicator counts.

```text
trailgrep feeds list [--presets]
```

| Argument or option | Meaning |
|---|---|
| `--presets` | List the built-in feeds with their licence instead |

### trailgrep feeds show

Show one feed: its schedule, last refresh, indicators and last error.

```text
trailgrep feeds show <name>
```

| Argument or option | Meaning |
|---|---|
| `<name>` | The name of the feed |

### trailgrep feeds add

Turn on a built-in feed, or add a feed of your own.

```text
trailgrep feeds add [<name>] [--preset NAME] [--url URL] [--type plain|csv|misp|stix|taxii] [--title TEXT] [--table NAME] [--option NAME=VALUE] [--every DURATION] [--expire-after DURATION] [--max-age DURATION] [--header "NAME: VALUE"] [--username NAME] [--password] [--token] [--secret-header NAME] [--allow-http] [--allow-private]
```

| Argument or option | Meaning |
|---|---|
| `[<name>]` | The name of your feed; its lookup table gets the same name |
| `--preset NAME` | A built-in feed: cisa_kev, tor_exit_nodes or feodo_tracker (`trailgrep feeds list --presets` shows them) |
| `--url URL` | The https address of the feed; for taxii the API root, for misp the feed's base address |
| `--type plain\|csv\|misp\|stix\|taxii` | Plain (one indicator on each line), csv, misp, stix or taxii |
| `--title TEXT` | Shown in lists (default: the name) |
| `--table NAME` | Another name for the lookup table (default: the feed's name) |
| `--option NAME=VALUE` | A setting of the type, such as collection=NAME for taxii or mapping='{"indicator": "ip"}' for csv; a value that is JSON is sent as JSON; repeat for more |
| `--every DURATION` | How often the feed is fetched: seconds, or 30m, 12h, 1d (default 1h; a built-in feed has its own) |
| `--expire-after DURATION` | Drop an indicator this long after the feed last listed it (default 30d); `never` keeps it for ever |
| `--max-age DURATION` | Also drop listed indicators that are older than this |
| `--header "NAME: VALUE"` | An extra request header; repeat for more. For a secret value use --secret-header |
| `--username NAME` | HTTP basic authentication |
| `--password` | Ask for the password of --username |
| `--token` | Ask for a token, sent as `Authorization: Bearer` |
| `--secret-header NAME` | Ask for the value of this request header, for example X-Api-Key; repeat for more |
| `--allow-http` | Fetch over plain http (needs settings:write) |
| `--allow-private` | Fetch from an address on the server's own network (needs settings:write) |

The feed is fetched once as it is added, so its lookup table is there at once. Try a feed of your own with `trailgrep feeds test` first. Secrets are asked for, or read from standard input one per line: the password, the token, then each --secret-header. Write ${NAME} in the URL or a header to have the server read that part from its own environment.

### trailgrep feeds refresh

Fetch a feed now, due or not, and write its lookup table.

```text
trailgrep feeds refresh <name>
```

| Argument or option | Meaning |
|---|---|
| `<name>` | The name of the feed |

### trailgrep feeds test

Fetch and parse a feed once and show its first indicators; saves nothing.

```text
trailgrep feeds test [<name>] [--preset NAME] [--url URL] [--type plain|csv|misp|stix|taxii] [--title TEXT] [--table NAME] [--option NAME=VALUE] [--every DURATION] [--expire-after DURATION] [--max-age DURATION] [--header "NAME: VALUE"] [--username NAME] [--password] [--token] [--secret-header NAME] [--allow-http] [--allow-private]
```

| Argument or option | Meaning |
|---|---|
| `[<name>]` | The name of a saved feed |
| `--preset NAME` | A built-in feed |
| `--url URL` | The https address of the feed; for taxii the API root, for misp the feed's base address |
| `--type plain\|csv\|misp\|stix\|taxii` | Plain (one indicator on each line), csv, misp, stix or taxii |
| `--title TEXT` | Shown in lists (default: the name) |
| `--table NAME` | Another name for the lookup table (default: the feed's name) |
| `--option NAME=VALUE` | A setting of the type, such as collection=NAME for taxii or mapping='{"indicator": "ip"}' for csv; a value that is JSON is sent as JSON; repeat for more |
| `--every DURATION` | How often the feed is fetched: seconds, or 30m, 12h, 1d (default 1h; a built-in feed has its own) |
| `--expire-after DURATION` | Drop an indicator this long after the feed last listed it (default 30d); `never` keeps it for ever |
| `--max-age DURATION` | Also drop listed indicators that are older than this |
| `--header "NAME: VALUE"` | An extra request header; repeat for more. For a secret value use --secret-header |
| `--username NAME` | HTTP basic authentication |
| `--password` | Ask for the password of --username |
| `--token` | Ask for a token, sent as `Authorization: Bearer` |
| `--secret-header NAME` | Ask for the value of this request header, for example X-Api-Key; repeat for more |
| `--allow-http` | Fetch over plain http (needs settings:write) |
| `--allow-private` | Fetch from an address on the server's own network (needs settings:write) |

Name a saved feed, a built-in feed with --preset, or a feed that is not saved yet with --url and --type. A saved feed with more options tries those changes on it.

### trailgrep feeds remove

Stop fetching a feed. Its lookup table stays.

```text
trailgrep feeds remove <name>
```

| Argument or option | Meaning |
|---|---|
| `<name>` | The name of the feed |

## trailgrep keys

Manage API keys.

### trailgrep keys create

Create an API key. The key is printed once and cannot be shown again.

```text
trailgrep keys create --name NAME --role ROLE [--user USER] [--expires-in-days N]
```

| Argument or option | Meaning |
|---|---|
| `--name NAME` | What the key is for. Required. |
| `--role ROLE` | A role the key carries: admin, detection_engineer, analyst, reader, ingest, agent or a custom role; repeat for more. Required. |
| `--user USER` | The user the key acts as (a username or a user id) |
| `--expires-in-days N` | The key stops working after this many days |

On a data directory, without --user, the key belongs to a service user named after the key, created when missing.

### trailgrep keys list

List the API keys. The keys themselves are never shown.

```text
trailgrep keys list
```

### trailgrep keys revoke

Revoke an API key.

```text
trailgrep keys revoke <id>
```

| Argument or option | Meaning |
|---|---|
| `<id>` | The id of the key, as `trailgrep keys list` shows it |

## trailgrep users

Manage users.

### trailgrep users list

List the users.

```text
trailgrep users list
```

### trailgrep users create

Create a user.

```text
trailgrep users create <username> [--role ROLE] [--admin] [--email ADDRESS] [--name TEXT] [--password-stdin] [--service]
```

| Argument or option | Meaning |
|---|---|
| `<username>` | The name the user signs in with |
| `--role ROLE` | A role for the user; repeat for more |
| `--admin` | An administrator: the same as --role admin |
| `--email ADDRESS` | The email address of the user |
| `--name TEXT` | The name to show |
| `--password-stdin` | Read the password from the first line of standard input |
| `--service` | A service account, not a person |

Without a password the user signs in through single sign-on or acts through API keys. The first administrator of a new installation: trailgrep users create NAME --admin --email ADDRESS --password-stdin --data-dir DIR

### trailgrep users set-role

Replace the roles of a user.

```text
trailgrep users set-role <user> <role> ...
```

| Argument or option | Meaning |
|---|---|
| `<user>` | A username or a user id |
| `<role> ...` | The roles the user holds from now on |

## trailgrep admin

Administer the server itself.

### trailgrep admin rotate-secrets

Re-encrypt the stored secrets with the current secret key.

```text
trailgrep admin rotate-secrets [--status]
```

| Argument or option | Meaning |
|---|---|
| `--status` | Show which key each stored secret is under and change nothing |

To change TRAILGREP_SECRET_KEY: set the new key as TRAILGREP_SECRET_KEY and the key before as TRAILGREP_SECRET_KEY_OLD, restart the server, run this command, then remove TRAILGREP_SECRET_KEY_OLD. Secrets kept as references (env:NAME, file:/path) are not stored and are not touched. No key and no secret is sent or printed.

### trailgrep admin acknowledge-restore

Say that the API keys, users and roles were looked at after a restore.

```text
trailgrep admin acknowledge-restore
```

After `trailgrep restore` into a data directory that did not hold the store of the workspace, keys, users and roles are as of the backup and nothing says what was revoked or removed since: the API keys, passwords, single sign-on connections and SCIM tokens of the backup are held and none of them signs in. Look through them (trailgrep keys list, trailgrep users list), take away what should not be there (trailgrep keys revoke), then run this command: it releases them, and what was taken away stays away. It needs the data directory and no key. After a restore with --credentials-as-of-backup nothing is held: what was revoked or removed since is valid again, the status of the server is degraded, and this command says that it was looked at.

## trailgrep auth

Passwords, sessions and two-step sign-in.

### trailgrep auth mfa

Two-step sign-in (an authenticator app).

#### trailgrep auth mfa status

Show whether two-step sign-in is on, for you or for another user.

```text
trailgrep auth mfa status [--username NAME] [--user USER]
```

| Argument or option | Meaning |
|---|---|
| `--username NAME` | The user to sign in as; the password is asked for, or read from standard input |
| `--user USER` | Another user, by username or id (an administrator's view) |

Without --username or --user this shows the user of the API key. Standard input, one value per line: the password of --username, then the sign-in code when the account has two-step sign-in.

#### trailgrep auth mfa disable

Turn your own two-step sign-in off.

```text
trailgrep auth mfa disable --username NAME
```

| Argument or option | Meaning |
|---|---|
| `--username NAME` | The user to sign in as; the password is asked for, or read from standard input. Required. |

Refused while the workspace requires two-step sign-in. Standard input, one value per line: the password of --username, then the sign-in code when the account has two-step sign-in, then a second code or a recovery code to confirm (a code works once).

#### trailgrep auth mfa recovery-codes

Replace your recovery codes and print the ten new ones.

```text
trailgrep auth mfa recovery-codes --username NAME
```

| Argument or option | Meaning |
|---|---|
| `--username NAME` | The user to sign in as; the password is asked for, or read from standard input. Required. |

The old codes stop working. Standard input, one value per line: the password of --username, then the sign-in code when the account has two-step sign-in, then a second code from the authenticator to confirm (a code works once).

#### trailgrep auth mfa reset

Remove a user's authenticator and recovery codes (administrators).

```text
trailgrep auth mfa reset <user> [--reason TEXT] [--yes]
```

| Argument or option | Meaning |
|---|---|
| `<user>` | A username or a user id |
| `--reason TEXT` | Why, for the audit log |
| `--yes` | Do not ask for confirmation |

For someone who lost both. Their sessions end, and they set up a new authenticator at the next sign-in when the workspace requires one.

### trailgrep auth password

Change your own password.

```text
trailgrep auth password --username NAME
```

| Argument or option | Meaning |
|---|---|
| `--username NAME` | The user to sign in as; the password is asked for, or read from standard input. Required. |

Your other sessions end. Standard input, one value per line: the password of --username, then the sign-in code when the account has two-step sign-in, then the new password. An administrator sets someone else's password in the web app or with PATCH /v1/users/{id}.

### trailgrep auth sessions

List the sessions of a user, or end them.

```text
trailgrep auth sessions [--username NAME] [--user USER] [--revoke] [--revoke-others]
```

| Argument or option | Meaning |
|---|---|
| `--username NAME` | The user to sign in as; the password is asked for, or read from standard input |
| `--user USER` | The user whose sessions to list, by username or id |
| `--revoke` | With --user, end every session of that user |
| `--revoke-others` | With --username, end your sessions on other devices |

With --user an administrator lists that user's sessions, and --revoke ends them all. With --username you sign in and --revoke-others ends every session of yours but this one. Standard input, one value per line: the password of --username, then the sign-in code when the account has two-step sign-in.

## trailgrep usage

Usage and cost.

### trailgrep usage quote

Quote what a steady ingest would cost.

```text
trailgrep usage quote --gb-per-day N [--profile full|lean|compact|slim] [--retention-days N] [--hosted-index]
```

| Argument or option | Meaning |
|---|---|
| `--gb-per-day N` | The GB of logs a day, for example 250. Required. |
| `--profile full\|lean\|compact\|slim` | How much of each event is indexed (default lean); the list price is the same for every profile |
| `--retention-days N` | How long events are kept, in days (default 30) |
| `--hosted-index` | The hosted service keeps the index instead of your bucket |

The figures are those of GET /v1/usage/quote: one index, a year of 365 days in 12 equal months, under the workspace's price table. The base fee of a month is its own line, beside the amount for the GB.

### trailgrep usage budget

The ingest budget of a calendar month.

#### trailgrep usage budget show

Show the budget, what was ingested this month and the projection.

```text
trailgrep usage budget show
```

#### trailgrep usage budget set

Set or change the ingest budget.

```text
trailgrep usage budget set [--monthly-gb N] [--warn-at FRACTIONS] [--on-exceed notify|pause] [--sink ID] [--cap CONNECTION=GB]
```

| Argument or option | Meaning |
|---|---|
| `--monthly-gb N` | The ceiling in GB for a calendar month (UTC) |
| `--warn-at FRACTIONS` | Fractions of the budget to announce, for example 0.5,0.8,1.0 |
| `--on-exceed notify\|pause` | What happens when the budget is reached (default notify) |
| `--sink ID` | The alert destination that is told; none to tell nobody |
| `--cap CONNECTION=GB` | Pause this connection for the rest of the UTC day after this many GB; repeat for more, CONNECTION=none removes one |

What you leave out keeps its value. `pause` pauses every connection when the budget is reached, until the month ends or the budget is raised.

#### trailgrep usage budget clear

Remove the ingest budget.

```text
trailgrep usage budget clear
```

## trailgrep backup

Write a backup of the data directory to a file.

```text
trailgrep backup <file> [--force] [--every SECONDS]
```

| Argument or option | Meaning |
|---|---|
| `<file>` | The backup file to write, for example trailgrep-backup.tar.gz (a name ending in .tar is not compressed) |
| `--force` | Replace the file when it exists |
| `--every SECONDS` | Refresh a verified snapshot on a separate path every N seconds after completion, until stopped (requires --force) |

The backup holds every SQLite database of the data directory, copied with SQLite's online backup, so the server may keep running. It does not hold the secret key, the lookup table files or the logs in the engine: back those up separately.

## trailgrep restore

Restore the data directory from a backup file.

```text
trailgrep restore <file> [--force] [--check] [--credentials-as-of-backup]
```

| Argument or option | Meaning |
|---|---|
| `<file>` | A file `trailgrep backup` wrote |
| `--force` | Restore into a data directory that is not empty (what is replaced is kept in a replaced-<time> folder inside it), and restore a backup that was made under another index prefix |
| `--check` | Only check the backup file; write nothing |
| `--credentials-as-of-backup` | Leave API keys, users and roles exactly as the backup has them: what was revoked, removed or narrowed since comes back and is listed (to get a deleted user back), and nothing is held where there is no store to compare with |

Stop the server first. The backup is checked against its checksums before anything is written, and a backup from a newer Trailgrep is refused. So is a backup of a deployment with another index prefix than TRAILGREP_ENGINE_INDEX_PREFIX says here, unless --force is given. An API key that was revoked, a user that was removed or disabled and a role that was narrowed since the backup stay so when the data directory still holds the store they were taken away in; the command lists them. Into a data directory without that store nothing says what was taken away, so the API keys, passwords, single sign-on connections and SCIM tokens of the backup are held: none of them signs in until an administrator has looked through them and released them with `trailgrep admin acknowledge-restore`. The administrator key of the environment (TRAILGREP_ADMIN_API_KEY) is not held, and neither are the tokens of push receivers. Every session of the backup is ended.

## trailgrep engine

Show the search engine, or move to another.

### trailgrep engine verify

Verify committed segments and receipts without changing the index.

```text
trailgrep engine verify [--index NAME] [--deep]
```

| Argument or option | Meaning |
|---|---|
| `--index NAME` | Indexes to verify, defaults to all listed indexes |
| `--deep` | Also read and validate every live token index and chunk |

### trailgrep engine show

Show which search engine this deployment uses and what is in it.

```text
trailgrep engine show
```

Prints the provider, the address, whether the engine answers, and every index of this deployment with its number of events. Exit status 1 when the engine does not answer.

### trailgrep engine move

Copy every index of this deployment to another search engine and verify it.

```text
trailgrep engine move --to PROVIDER [--to-url URL] [--index NAME] [--dry-run] [--force]
```

| Argument or option | Meaning |
|---|---|
| `--to PROVIDER` | The engine to move to: chunk or quickwit, or package.module:Class for a provider of your own. Required. |
| `--to-url URL` | Where the new engine is (default: the provider's usual address on this machine; for chunk, the folder chunks in the data directory) |
| `--index NAME` | Move this index only; repeat it or separate names with commas (default: every index of this deployment) |
| `--dry-run` | Show what would be copied and write nothing |
| `--force` | Delete an index on the new engine when it is already there with other contents, and copy it whole |

Stop the server first, so that no new event arrives while the indexes are copied. The engine in use is only read: nothing in it is deleted or changed, and it stays the engine of the deployment until you change the settings `engine` and `engine_url` (TRAILGREP_ENGINE and TRAILGREP_ENGINE_URL) and start the server again. Running the command again copies only what is missing. Exit status 1 when an index did not verify.

### trailgrep engine compact

Merge the segments of the built-in engine now and write old ones again.

```text
trailgrep engine compact [--index NAME]
```

| Argument or option | Meaning |
|---|---|
| `--index NAME` | Merge this index only; repeat it or separate names with commas (default: every index of this deployment) |

The built-in engine (chunk) merges segments by itself while events are ingested. This command does all of it at once: segments are merged up to TRAILGREP_CHUNK_SEGMENT_CHUNKS chunks each, a segment whose word index is one piece is written again with the index cut into slices, and the object that holds the footers of the segments is written. Run it after an upgrade or after changing those sizes; searches and ingest go on while it runs. An index is written again in full at most, so it takes about as long as ingesting it did. Exit status 1 when an index could not be merged.

### trailgrep engine repair

Go on with an index of the built-in engine that has lost segments.

```text
trailgrep engine repair --index NAME [--without-record] [--unacknowledged adopt|drop]
```

| Argument or option | Meaning |
|---|---|
| `--index NAME` | The index to repair; repeat it or separate names with commas. Required. |
| `--without-record` | When the record of an index is gone or cannot be read, write one from the segments that are stored. This can bring back events that were deleted, and have events of an unfinished merge there twice. A segment of new events that has no receipt is kept in the index and counted: the lost record may have named it |
| `--unacknowledged adopt\|drop` | What to do with segments of new events that have no receipt: adopt applies deletions and retention before taking the remaining events into the index, which stores events twice when their writer was stopped and its caller sent them again; drop removes them. Without it they are counted and kept |

The built-in engine (chunk) keeps a record of the segments that are part of an index. When a segment the record names is no longer stored, searches of the index fail and say so, because an answer would lack the events of that segment. Put the segment back when you can. When you cannot, this command writes a record of the segments that are stored: searches work again, and the events of the lost segments are gone from the index. It prints the segments it gave up. Nothing is changed in an index that lost nothing. When the record itself is gone or cannot be read, the command stops and changes nothing: what is stored does not say which merges and deletions were completed. Put the record back from a copy, or pass --without-record. The command also counts the segments of new events that are stored without a receipt: they are not part of the index, and what is stored does not say whether their writer was stopped before it was done or their receipt was lost. --unacknowledged says what to do with them. Exit status 1 when an index could not be repaired.

## trailgrep node

Run a search node or an ingest node of a deployment on several machines.

### trailgrep node search

Read chunks of the chunk engine for the searches a server plans.

```text
trailgrep node search [--listen HOST:PORT] [--workers N]
```

| Argument or option | Meaning |
|---|---|
| `--listen HOST:PORT` | Where to listen (default 127.0.0.1:8291; 0.0.0.0:8291 to be reached from other machines) |
| `--workers N` | Worker processes that read chunks (default: TRAILGREP_CHUNK_SCAN_WORKERS, else one for each processor of the machine) |

The node reads the place --engine-url (TRAILGREP_ENGINE_URL) names: the bucket or the folder the server has. Requests have to be signed with TRAILGREP_CLUSTER_KEY, the same value on the server and on every node. Enable node TLS for encryption and restrict access to planners. Name the nodes to the server in TRAILGREP_CHUNK_SEARCH_NODES. Ctrl-C or SIGTERM stops it.

### trailgrep node ingest

Ingest the objects of a source together with every other node started with the same command.

```text
trailgrep node ingest <path> --source TYPE --index NAME [--job NAME] [--partitions N] [--state URL] [--all-files] [--profile full|lean|compact|slim] [--workers N] [--batch-events N] [--batch-bytes N] [--lease-seconds SECONDS] [--watch] [--interval SECONDS] [--forget]
```

| Argument or option | Meaning |
|---|---|
| `<path>` | A folder every node sees, or a URL: s3://bucket/prefix, gs://bucket/prefix, az://container/prefix, file:///folder |
| `--source TYPE` | The source type of the files, for example aws:cloudtrail. Required. |
| `--index NAME` | The index to write to; it is created when missing. Required. |
| `--job NAME` | The name of the job (default: made from the index, the path and the source type) |
| `--partitions N` | Parts the files are spread over; one node works on a part at a time (default 64) |
| `--state URL` | Where the job is kept: a bucket or a folder every node sees (default: next to the index of the chunk engine) |
| `--all-files` | Ingest every file under the path, also files whose names do not look like this source type (default: what TRAILGREP_INGEST_ALL_FILES says, else no) |
| `--profile full\|lean\|compact\|slim` | The profile of an index this command creates (default lean) |
| `--workers N` | Processes of this node that ingest (default: TRAILGREP_INGEST_WORKERS, else one for each processor of the machine) |
| `--batch-events N` | Events in one request to the engine (default 16000) |
| `--batch-bytes N` | Input bytes per worker batch before flushing, subject to the node's input allowance (default 67108864) |
| `--lease-seconds SECONDS` | How long after a node died its work is taken over (default 60) |
| `--watch` | Keep running and ingest new files as they arrive |
| `--interval SECONDS` | With --watch, how often to look for new files (default 30) |
| `--forget` | Ingest nothing: forget what the job has written down as done, so that the nodes started next read every file again. For an index that was deleted. Stop every node of the job first |

Every node of a job is started with the same path, source type, index and --partitions; they find each other through small objects kept next to the index (or in --state), and need no address of one another. A node can be added or stopped at any time. An object is ingested once; when a node is killed, the events of its last request can be ingested twice. Exit status 1 when the node gave up or a file could not be read.

### trailgrep node status

Show how far the ingest job of a source has got and who works on it.

```text
trailgrep node status <path> --source TYPE --index NAME [--job NAME] [--partitions N] [--state URL] [--all-files]
```

| Argument or option | Meaning |
|---|---|
| `<path>` | A folder every node sees, or a URL: s3://bucket/prefix, gs://bucket/prefix, az://container/prefix, file:///folder |
| `--source TYPE` | The source type of the files, for example aws:cloudtrail. Required. |
| `--index NAME` | The index to write to; it is created when missing. Required. |
| `--job NAME` | The name of the job (default: made from the index, the path and the source type) |
| `--partitions N` | Parts the files are spread over; one node works on a part at a time (default 64) |
| `--state URL` | Where the job is kept: a bucket or a folder every node sees (default: next to the index of the chunk engine) |
| `--all-files` | Ingest every file under the path, also files whose names do not look like this source type (default: what TRAILGREP_INGEST_ALL_FILES says, else no) |

Give the path, the source type and the index the nodes were started with. Nothing is written.

## trailgrep mcp

Run the MCP server for AI agents.

```text
trailgrep mcp [--stdio] [--http HOST:PORT]
```

| Argument or option | Meaning |
|---|---|
| `--stdio` | Talk over standard input and output (the default) |
| `--http HOST:PORT` | Serve streamable HTTP on a local port instead, for example 127.0.0.1:8281 |

The MCP server holds no data: it forwards each message to the API server at --api-url with the API key, so the key's role decides what an agent can do.

## trailgrep bench

Run a benchmark suite from bench/.

```text
trailgrep bench <suite> [<options> ...]
```

| Argument or option | Meaning |
|---|---|
| `<suite>` | The suite: b0_correctness, b1_ingest, b2_index_size, b3_freshness, b4_latency, b5_baselines, or the short name: correctness, ingest, index-size, freshness, latency, baselines |
| `[<options> ...]` | Options for the suite |

Options after the suite name go to the suite, for example: trailgrep bench ingest --data DIR --workers 8. The benchmarks ship with the source repository, not with the installed package.

## trailgrep status

Show whether the engine, the sources, the rules and the sinks are healthy.

```text
trailgrep status
```

Exit status 1 when the status is not ok.

## trailgrep config

Show the settings; export, compare and apply configuration as code.

### trailgrep config show

Print the settings in effect and where each one comes from. Secrets are never printed.

```text
trailgrep config show
```

### trailgrep config export

Write the configuration of the server as one YAML document.

```text
trailgrep config export [--out FILE] [--kinds A,B]
```

| Argument or option | Meaning |
|---|---|
| `--out FILE` | The file to write (default: standard output) |
| `--kinds A,B` | Only these kinds, separated by commas: roles, indexes, lookups, sinks, storage_accounts, connections, index_rules, collect_rules, saved_queries, dashboards, playbooks, reports, settings |

No secret is written: a stored secret becomes {secret_ref: NAME}. Detection rules, users and API keys are not in the document.

### trailgrep config diff

Say what differs between a configuration document and the server.

```text
trailgrep config diff --file FILE [--prune] [--kinds A,B]
```

| Argument or option | Meaning |
|---|---|
| `--file FILE` | The configuration document, or - for standard input. Required. |
| `--prune` | Also count what the server has and the document has not |
| `--kinds A,B` | Only these kinds, separated by commas: roles, indexes, lookups, sinks, storage_accounts, connections, index_rules, collect_rules, saved_queries, dashboards, playbooks, reports, settings |

Exit status 1 when something differs, 0 when nothing does: a step for CI.

### trailgrep config apply

Change the server to match a configuration document.

```text
trailgrep config apply --file FILE [--dry-run] [--prune] [--secrets-file FILE] [--update-secrets] [--skip-checks] [--kinds A,B] [--yes]
```

| Argument or option | Meaning |
|---|---|
| `--file FILE` | The configuration document, or - for standard input. Required. |
| `--dry-run` | Show the plan and change nothing |
| `--prune` | Delete what the server has and the document has not, for the kinds in the document; never an index or a lookup table |
| `--secrets-file FILE` | A YAML file of `NAME: value` lines for the secrets |
| `--update-secrets` | Also send the secrets given, to objects that are otherwise unchanged |
| `--skip-checks` | Save a new connection even when its checks fail |
| `--kinds A,B` | Only these kinds, separated by commas: roles, indexes, lookups, sinks, storage_accounts, connections, index_rules, collect_rules, saved_queries, dashboards, playbooks, reports, settings |
| `--yes` | Do not ask before deleting (--prune) |

A field the document leaves out is left as it is. Applying the same document twice changes nothing the second time. The value of {secret_ref: NAME} is read from --secrets-file, else from the environment variable TRAILGREP_CONFIG_SECRET_NAME.

## trailgrep completion

Print a shell completion script.

```text
trailgrep completion bash|zsh
```

| Argument or option | Meaning |
|---|---|
| `bash\|zsh` | The shell to write the script for |

Load it with: source <(trailgrep completion bash)

## trailgrep version

Print the version.

```text
trailgrep version
```
