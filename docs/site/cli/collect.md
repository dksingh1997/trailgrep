---
title: Collect logs
description: Look up source types, ingest files from a folder or a bucket, backfill older objects, run and manage connections, print the settings for a log forwarder and manage syslog listeners from the terminal.
order: 30
---

# Collect logs

These commands bring events into Trailgrep. Use `ingest` to load files once or keep loading
them without a server, `backfill` to index older objects of an index rule, and
`connections` to see and steer the sources a server collects from. `intake` prints the
settings for a log forwarder and manages the syslog ports.

```bash
trailgrep ingest ./logs --source custom:json --index app --profile lean
```

```text
Created the index app.
Ingested 1 file, 3 events (333 B) into app in 0.0 s.
```

> **Note** The outputs on this page come from test runs with local folders and a stand-in
> for the search engine. Ingest from S3, Google Cloud Storage and Azure Blob Storage was
> not run for this page, and neither was ingest with more than one worker process.

## trailgrep sources

`sources list` shows the built-in source types and `sources show` prints how one arrives,
its format and its setup notes. These commands need no data directory and no server.

```bash
trailgrep sources list --category identity
```

```text
ID                TITLE                                             CATEGORY  ARRIVES BY  FORMAT
1password:events  1Password events                                  identity  pull        jsonl
auth0:logs        Auth0 logs                                        identity  push        jsonl
azure:signin      Microsoft Entra ID sign-in logs (storage export)  identity  s3, push    jsonl
duo:admin         Cisco Duo administrator activity                  identity  pull        jsonl
duo:auth          Cisco Duo authentication logs                     identity  pull        jsonl
entra:audit       Microsoft Entra ID audit logs                     identity  pull        jsonl
entra:signin      Microsoft Entra ID sign-in logs                   identity  pull        jsonl
google:alerts     Google Workspace Alert Center                     identity  pull        jsonl
google:workspace  Google Workspace activity                         identity  pull        jsonl
okta:system       Okta System Log                                   identity  pull        jsonl
teleport:audit    Teleport audit events                             identity  s3, push    jsonl
```

The categories are `cloud`, `identity`, `code`, `endpoint`, `network`, `saas` and
`custom`.

```bash
trailgrep sources show aws:cloudtrail
```

```text
id           aws:cloudtrail
title        AWS CloudTrail
category     cloud
arrives by   s3
format       cloudtrail
compression  gzip
file names   (^|/)AWSLogs/(o-[a-z0-9]+/)?\d{12}/CloudTrail/[^/]+/\d{4}/\d{2}/\d{2}/[^/]+\.json\.gz$
time fields  eventTime
```

The setup notes of the source type follow those lines.

With `--api-url`, `sources show` asks the server instead. It prints the entry of that
server's catalogue: the vendor, a short description, and a table of the ways to connect
the source, with the setup time and the fields that each way needs. `--json` has every
field with its hint.

An unknown id fails with status 1:

```text
trailgrep: No such source type: nope. Run `trailgrep sources list` to see them all.
```

## trailgrep ingest

`ingest` reads log files, parses and normalizes them as one source type, and writes the
events to an index. It talks to the search engine itself, so no server has to run. The
index is created when it does not exist.

```bash
trailgrep ingest ./logs --source custom:json --index app
```

```text
Nothing new: the 1 matching files under logs were ingested before.
```

The command remembers what it ingested in the data directory. Run it again after new
files arrive, or after a failure, and it reads only what is new.

What it remembers is true of one index. When the index was deleted since, with
`trailgrep index delete` or in any other way, the files are not in the index of the
same name that takes its place. The command then ingests every file again and says
so; with `--json` the result has `"index_replaced": true`. With `--watch`, an index
that is deleted while the command runs stops it with status 1, and one that was
deleted and created again gets every file again. A search engine that cannot tell an
index from an earlier one of the same name is trusted for as long as the index
exists: delete the index and let the command create it, and every file is read again.

Two runs for the same files may overlap, for example when a timer starts the next run
while the one before is still working. A run claims each file in the data directory
before it reads it. A run that finds a file claimed leaves it to the run that holds
it and reads the other files. It says which files it left and to which process, and
its status is still 0; with `--json` the result has `held`, `held_files`, `held_by`
and `held_seconds`. With `--watch` it says so in the round in which it leaves a file,
and reads the file in a later round, when the other run has let it go.

A run keeps its claims for as long as it works: it renews them all the time, however
long one file or one request takes. A claim is given back when the file is done and
when the run ends. That includes a run that is interrupted with
Ctrl-C, and one that is ended with `SIGTERM` or `SIGHUP` (the time limit of a timer,
a container that stops, a terminal that closes): the next run reads its files at
once. A run that was killed outright gives nothing back. The files it held are left
alone until its claim is 5 minutes old, and then the next run reads them.
`TRAILGREP_INGEST_CLAIM_SECONDS` changes that time, from 60 seconds to 7 days, and
`held_seconds` in the result is that time. A run that works renews its claims five
times within it, which is every 60 seconds when nothing is set.
`TRAILGREP_INGEST_CLAIM_BEAT_SECONDS` sets the seconds from one renewal to the next,
from 1 to a third of that time: a larger value is cut to that, so that one renewal
that fails or comes late does not cost a claim.

A run that cannot write to the data directory ends with status 1 and names what
failed: a disk that is full, a state database that another program holds locked. It
does not go on without writing down what it did, and with `--workers` it ends its
worker processes first. A renewal that fails is tried again at the next one. When
none has worked for as long as a claim may get old, another run may take the files
over, so the run sends nothing more and ends with status 1. What it had written down
stays, and the next run reads the rest.

A process that was stopped as a whole for longer than that (a machine that was
suspended, a debugger) renews nothing, and another run may take its files over
meanwhile. When it goes on it finds that out before it sends or writes anything: it
looks at its claims before every request to the search engine, and it writes down
what it did with a file only while the file is its own. It then sends nothing more
and ends with status 1. The files belong to the run that took them over; run the
command again and it reads what is left. With the built-in engine no event is
stored twice that way. An engine that gives no receipt cannot say what it has of a
file that was not written down yet. The run that takes such a file over reads it
from its first event, as a run does after a kill, so what the stopped run had sent
of that file is stored twice, with the same `_id`. A request that was on its way
when the process was stopped is part of that: it cannot be taken back.

The claims are as sound as the file locking under the data directory, so every run
for one data directory is on one host
([Where this is safe](../operations/running-more-than-one.md#where-this-is-safe)).
How old a claim is, is judged by the clock of that host. When the clock is set
forward by more than that time while two runs overlap, the one that holds a file can
lose it to the other, and stops as described above. A run that hangs keeps its files
for as long as its process is there: a run that leaves files to it names the process.

A file that cannot be opened, because a permission is missing or a mount is away, is
tried again by every run. A file that fails three times for what it holds is given
up. From then on every run names it, says that it is not in the index, and ends with
status 1; with `--json` the result has `given_up` and `given_up_files`. The command
never says of such a file that it was ingested. A given-up file is read again when
it changes (another size or modification time), or when you pass `--retry-failed`.
With `--watch` the command says that a file is given up in the round in which that
happens, and not only when it ends.

What it remembers is kept for each index apart. A folder that is ingested into two
search engines in turn, with `--engine-url`, is read once for each of them, and a run
that goes back to an engine reads only the files that are new to that one.

An index that `trailgrep engine move` copied to another engine is not a new index to
the command. The move tells the copy which index it is a copy of once it has compared
the two, and the command gives the copy what it remembered for that index at the
moment the move started. So the first run for the new engine reads only the files
that the engine in use got after that, and the copy holds no event twice. From then
on each of the two indexes has its own list: a file that is ingested into one of them
is still read for the other when you go back. An engine that has no place to keep
what the move tells it (Quickwit has none) has it kept in the data directory the move
ran with; run the move with the data directory that `trailgrep ingest` uses. See
[Move to another search engine](../operations/move-engines.md).

| Argument or option | Meaning |
|---|---|
| `<path>` | A file, a folder, or a URL: `s3://bucket/prefix`, `gs://bucket/prefix`, `az://container/prefix`, `file:///folder` |
| `--source TYPE` | The source type of the files, for example `aws:cloudtrail`. Required |
| `--index NAME` | The index to write to. Required |
| `--profile` | The profile of an index this command creates: `full`, `lean` (default), `compact` or `slim`. See [index profiles](../ingestion/index-profiles.md) |
| `--watch` | Keep running and ingest new files as they arrive. Stop with Ctrl-C |
| `--interval SECONDS` | With `--watch`, how often to look for new files. Default 10 |
| `--workers N` | Processes that parse and send files. Default 1 |
| `--all-files` | Ingest every file under the path, also files whose names do not look like this source type |
| `--retry-failed` | Read again the files that were given up after they failed several times |

Each source type knows what its file names look like. A CloudTrail ingest reads only
keys that match the CloudTrail layout, so pointing it at a folder of other files ingests
nothing and says why. Use `--all-files` to override that.

With `--workers` above 1 the command ends when its worker processes were told to, also
when one of them does not end: a worker that is still there 30 seconds after it was
asked to stop is terminated, and one that is still there 5 seconds after that is
killed. The command then says on standard error which worker had to be killed. The
files that worker had not finished are not written down as ingested, so the next run
reads them. The environment variable `TRAILGREP_INGEST_WORKER_KILL_SECONDS` (5, from
0.1 to 600) changes how long a terminated worker gets before it is killed.

Bad input stops the command with status 2 before anything is read:

```text
trailgrep: No such file or folder: missing. Give a file, a folder, or a URL such as s3://bucket/prefix.
```

```text
trailgrep: --source: no such source type nope. Run `trailgrep sources list` to see them all.
```

`ingest` works on this machine only. With `--api-url` it stops with status 2 instead of
filling a local index while you meant a server.

## trailgrep backfill

An index rule ingests new objects as they arrive. A backfill indexes the older objects
the rule matches, optionally limited to a time range of their last-modified times.

```bash
trailgrep backfill start --rule ir_01makqwh80kqyn75pdzzwnnrws --from 2026-12-23T00:00:00Z --to now
```

```text
id          bf_01makqwh800g50mkvyt971nxs2
status      pending
index rule  ir_01makqwh80kqyn75pdzzwnnrws
index       app
from        2026-12-23T00:00:00Z
to          2026-12-24T10:00:00Z
estimate    1 objects, 0.0 GB, about 0 seconds
done        0%
objects     0 done, 0 failed, - in all
events      0
read        0 B
started     -
finished    -
error       -
fix         -
```

The server runs backfills in the background. On a data directory with no server the
command adds a note that says so:

```text
note: The backfill waits for a server on this data directory to run it. With no server running, run `trailgrep collect run`.
```

`trailgrep backfill status` lists the backfills, or shows one when you give its id.
`trailgrep backfill cancel <id>` stops one that is pending or running.

```bash
trailgrep backfill status
```

```text
ID                             INDEX RULE                     INDEX  STATUS  DONE  OBJECTS  EVENTS  ERROR
bf_01makqwh800g50mkvyt971nxs2  ir_01makqwh80kqyn75pdzzwnnrws  app    done    100%  1/1      3       -
```

An unknown rule fails with status 1:

```text
trailgrep: There is no index rule with the id nope. GET /v1/index-rules lists them.
```

## trailgrep collect run

`collect run` does once what the server does on a schedule: it runs the due work of
every connection (pull collectors and new files) and the pending backfills.

```bash
trailgrep collect run
```

```text
Ran 0 connections and 1 backfill; skipped 0 connections (paused, not due, or busy).
```

Use it on a data directory with no server, for example from cron on a small
installation or to finish a backfill by hand. `--rule ID` limits it to the connection
that uses one collect rule or index rule.

> **Warning** Do not run `collect run` while a server uses the same data directory. The
> server already does this work, and two runners would compete for it. With `--api-url`
> the command stops with status 2.

## trailgrep connections

A connection is a configured source: a bucket, a pull collector or a push receiver.
You create connections in the web app or through the API. From the terminal you can
list them, check them, pause and resume them, and read the records they refused.

```bash
trailgrep connections list
```

```text
No connection yet. Add one in the web app under Sources, or with POST /v1/connections.
```

| Command | What it does |
|---|---|
| `trailgrep connections list` | Lists the connections with their health. `--source-type TYPE` and `--status STATUS` filter the list |
| `trailgrep connections show <id>` | Shows one connection with its health and the reason for it |
| `trailgrep connections test <id>` | Runs the access checks of a saved connection and prints one line per check |
| `trailgrep connections pause <id>` | Stops collecting from the connection |
| `trailgrep connections resume <id>` | Starts collecting again |
| `trailgrep connections rejects <id>` | Lists the records the connection could not use, newest first. `--clear` drops the kept records |

The health values are `healthy`, `delayed`, `quiet`, `failing`, `paused` and `waiting`.
`connections test` exits with status 1 when a check fails.

### Rejected records

A record that cannot be used is skipped, and the connection keeps the last of them for
seven days: when it arrived, why it was refused, where it was and how it starts.
`trailgrep connections rejects` prints that list. In this run three records were pushed to
a receiver: one event, one JSON array and one empty object.

```bash
trailgrep connections rejects con_01makqwh808f8xcphgvx0xgm3k
```

```text
AT                    REASON         COUNT  WHERE  LINE  TEXT
2026-12-24T10:00:00Z  empty_object   1      http   3     {}
2026-12-24T10:00:00Z  not_an_object  1      http   2     [1,2]
```

| Option | What it does |
|---|---|
| `--reason CODE` | Shows only the records refused for one reason, for example `not_an_object` |
| `--limit N` | Shows at most N records, from 1 to 500. The default is 50 |
| `--clear` | Drops the kept records of the connection. They cannot be brought back |
| `--yes` | Clears without asking for the connection name |

When the connection kept more records than the page shows, a note on standard error
gives the total. `--json` prints every field of each record, including the message that
explains the reason and whether the text was masked.

`--clear` drops the kept list of the connection and needs the permission
`connections:write`. It cannot be combined with `--reason`. In a terminal it asks you to
type the name of the connection. In a script pass `--yes`:

```bash
trailgrep connections rejects con_01makqwh808f8xcphgvx0xgm3k --clear --yes
```

```text
Cleared 2 rejected records of App logs.
```

[Rejected records](../ingestion/rejected-records.md) lists the reasons, what is kept
and masked, and how to read the data again.

## trailgrep intake

A push connection has a receiver, and a receiver can be reached through several doors:
JSON over HTTP, the Splunk HEC protocol, OTLP, the Elasticsearch bulk protocol, and a
syslog port. `trailgrep intake endpoints` lists the doors of the server, and prints the
settings to paste into a forwarder. `trailgrep intake listeners` manages the syslog ports.

```bash
trailgrep intake endpoints --connection con_01makqwh80vfkevswdfypytjbe
```

```text
DOOR     WHAT                            SEND TO                                                                      TOOLS
http     HTTP push (JSON)                http://127.0.0.1:8280/v1/collect/http/cr_01makqwh80x52za3yws71zcx6k          curl, fluent-bit, vector
hec      Splunk HEC-compatible           http://127.0.0.1:8280/services/collector/event                               curl, fluent-bit, vector
otlp     OpenTelemetry (OTLP/HTTP logs)  http://127.0.0.1:8280/v1/collect/otlp/cr_01makqwh80x52za3yws71zcx6k/v1/logs  otel, fluent-bit, vector, curl
elastic  Elasticsearch bulk-compatible   http://127.0.0.1:8280/v1/collect/elastic/cr_01makqwh80x52za3yws71zcx6k       filebeat, logstash, fluent-bit, vector, curl
syslog   Syslog (UDP, TCP, TLS)          tcp://127.0.0.1:5514                                                         rsyslog, syslog-ng, fluent-bit, vector
```

`--connection` fills the receiver of that push connection into the addresses. Without
it they hold `<receiver_id>`. The addresses start with the public URL of the server
(`TRAILGREP_PUBLIC_URL`). The syslog row shows the usual port 5514 unless you name a
listener with `--listener`, and a note on standard error says so: the port is open only
when a listener has it.

### Settings for a forwarder

With `--tool`, the command prints the settings for one forwarder and nothing else on
standard output, so you can write them to a file. The tools are `fluent-bit`, `vector`,
`otel` (the OpenTelemetry Collector), `filebeat`, `logstash`, `rsyslog`, `syslog-ng`
and `curl`.

```bash
trailgrep intake endpoints --connection con_01makqwh80vfkevswdfypytjbe --tool otel
```

```text
receivers:
  otlp:
    protocols:
      grpc:
      http:

exporters:
  otlphttp/trailgrep:
    logs_endpoint: "http://127.0.0.1:8280/v1/collect/otlp/cr_01makqwh80x52za3yws71zcx6k/v1/logs"
    encoding: proto
    compression: gzip
    headers:
      Authorization: "Bearer <token>"

service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [otlphttp/trailgrep]
```

The token is never filled in. The server keeps only a hash of it, so replace `<token>`
with the token that was shown once, when the connection was created. Notes on standard
error name each placeholder that is left in the text.

A forwarder that can use several doors gets one block for each door, under a comment
line such as `# elastic: Vector (elasticsearch sink)`. `--door` prints one block
without the comment line:

```bash
trailgrep intake endpoints --connection con_01makqwh80vfkevswdfypytjbe --tool fluent-bit --door http
```

| Option | What it does |
|---|---|
| `--connection ID` | Fills the receiver of this push connection into the addresses |
| `--listener ID` | Fills the port and protocol of this syslog listener into the syslog settings |
| `--tool NAME` | Prints the settings for this forwarder |
| `--door NAME` | With `--tool`, only this door: `http`, `hec`, `otlp`, `elastic` or `syslog` |

`--json` prints the whole catalogue of `GET /v1/intake/endpoints`, or with `--tool` the
chosen blocks with their door, title and language.

> **Note** The settings are the ones the server holds for each forwarder. The option
> names were read from the documentation of each tool. None of the blocks was run with
> the tool itself.

### Syslog listeners

A syslog listener is a port that the server opens for the receiver of one push
connection. Every line the port takes is ingested as that connection, so the source
type of the connection decides how a line is parsed.

```bash
trailgrep intake listeners add Firewalls --connection con_01 --port 5514 --allow 198.51.100.0/24
```

```text
Added the listener Firewalls (lsn_01) on tcp 0.0.0.0:5514. Status: listening.
```

| Command | What it does |
|---|---|
| `trailgrep intake listeners list` | Lists the listeners with their status and counters |
| `trailgrep intake listeners add <name> --connection ID --port N` | Stores a listener and opens its port |
| `trailgrep intake listeners disable <id>` | Closes the port and keeps the settings |
| `trailgrep intake listeners enable <id>` | Opens the port of a disabled listener |
| `trailgrep intake listeners remove <id>` | Deletes the listener and closes its port |

| Option of `add` | What it does |
|---|---|
| `--protocol udp\|tcp\|tls` | The protocol. The default is `tcp` |
| `--host ADDRESS` | The address of the server to bind. The default is `0.0.0.0`, every IPv4 address |
| `--allow CIDR` | Accepts only senders in this block. Repeat it for more blocks. The default accepts every sender |
| `--tls-cert FILE`, `--tls-key FILE` | With `--protocol tls`: the PEM files on the server with the certificate and its private key |
| `--disabled` | Stores the listener without opening the port |

```bash
trailgrep intake listeners list
```

```text
ID      NAME       PROTOCOL  ADDRESS       RECEIVER  STATUS     RECEIVED  STORED  DROPPED  LAST LINE
lsn_01  Firewalls  tcp       0.0.0.0:5514  cr_01     listening  12        11      1        2026-12-24T09:59:58Z
```

The status is `listening`, `failed`, `disabled` or `stopped`. For a listener that is
`failed` or `stopped`, a note on standard error gives the reason. `add` and `enable`
exit with status 1 when the listener is stored but its port could not be opened:

```text
trailgrep: The listener Firewalls is stored but its port is not open: TCP port 5514 on 0.0.0.0 is in use by another program.
```

- A port below 1024 is refused unless the server runs with
  `TRAILGREP_INTAKE_ALLOW_LOW_PORTS=true`. Use a port such as 5514 and forward 514 to it.
- A port that another listener uses is refused with the name of that listener.
- The process that does the background work opens the ports. A listener that was just
  added can be `stopped` for a few seconds until that process has started it.
- `enable` and `disable` read the listener and write all its settings back with one
  field changed.

> **Note** The listener commands were tested with a scripted server that answers the
> requests: the environment the tests run in cannot open a port. No listener was created
> on a real server from the command line, and no syslog line was sent to one.

## Related

- [Sources](../ingestion/index.md) describes how data arrives.
- [Backfills](../ingestion/backfill.md) explains estimates and progress.
- [Source health](../ingestion/source-health.md) explains the health values.
- [Forwarders](../ingestion/forwarders/index.md) says which door to use for which tool.
- [Syslog](../ingestion/forwarders/syslog.md) explains listeners, framing and TLS.
- [Command reference](reference.md) lists every option.
