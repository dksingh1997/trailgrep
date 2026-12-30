---
title: Upgrading
description: Move a deployment to a new version of Trailgrep, know what the restart interrupts, check the result, and go back if you must.
order: 60
---

# Upgrading

An upgrade replaces the Trailgrep code and restarts the server. The server brings its
database up to date when it starts. This page covers what happens during the restart,
what to check afterwards and how to go back. The commands for each install path
(a host, Docker, ECS, Kubernetes) are in
[Upgrade and back up](../getting-started/upgrade-and-backup.md).

## The shortest example

Before and after, ask the server what it runs:

```bash
curl http://127.0.0.1:8280/v1/status -H "Authorization: Bearer $API_KEY"
```

The parts that matter, from a real answer of the server code:

```json
{
  "status": "ok",
  "version": "0.1.0",
  "store": {"schema_version": 7, "audit_backlog": 25, "secret_key_set": true},
  "services": {"running": ["agent", "cases", "connections", "dashboards", "detect", "entities", "health", "lookups", "mcp", "queryapi", "reports", "sysindex"], "missing": ["respond"]},
  "routes": {"skipped": []}
}
```

Write down `version` and `store.schema_version` before you start. The command line
tool prints the version too: `trailgrep version` answered `trailgrep 0.1.0`.

## The procedure

1. Read the release notes of the new version.
2. Back up the databases with `trailgrep backup <file>`. See
   [Backup and restore](backup-and-restore.md). This is the only way back once the new
   version has changed the database.
3. Check your rule files against the new version before you deploy it:
   `trailgrep rules validate rules/` and `trailgrep rules test rules/`. A rule key that the
   new version refuses is cheaper to find here.
4. Stop the server, replace the code or the image, start the server.
5. Run the checks under "After the upgrade".

The built-in engine is part of Trailgrep and is upgraded with it. If you run Quickwit,
do not change its version on its own. Trailgrep is built and tested with Quickwit 0.9.3;
a release that moves to another version says so.

## What the server does when it starts

**It checks the configuration.** An unknown setting, a wrong value or a secret key
that is too short stops the start, and the message lists every problem at once, not
only the first. With `tls_cert` and `tls_key` set, a certificate and key that cannot be
used stop the start as well; see [TLS and reverse proxies](tls.md).

**It picks the data directory.** Without `data_dir`, the server uses `trailgrep-data` in
the working directory. Earlier builds of the server used `data` when it was started
with `python3 -m trailgrep.server`. Such a server keeps reading an existing `data` folder
that holds `trailgrep.db`, and prints one notice that says so and how to make the choice
explicit. A server started with `trailgrep serve` always used `trailgrep-data`, so nothing
changes for it. Setting `TRAILGREP_DATA_DIR` to an absolute folder avoids the question;
see [Server configuration](configuration.md).

**It migrates the database.** `trailgrep.db` records which migrations ran. The server
applies every newer one in one transaction, each together with its version row. A
migration that fails leaves the database exactly as it was, and the server does not
start.

A migration takes no time you would notice, with two exceptions. Version 6 builds an
index over the audit events that still wait to be indexed. With a million of them
waiting, that start took two seconds longer.

Version 7 gives a `time` to every alert that was stored without one: the `created_at`
the alert itself says, or else the moment its record was written. A list of alerts for
a period reads that field, so such an alert was in no period before. Nothing else in
the alert changes. With 100,000 alerts to repair, that start took two to three seconds
longer; with none, a tenth of a second.

The server takes the write lock of the database for this step. When another process
is in the middle of a change at that moment, the server waits for it, for up to 10
seconds. If that process is still writing then, the server does not start and has
changed nothing. This is what a server printed when a second process kept the lock:

```text
Trailgrep cannot start: The metadata database is locked: another process was writing to it for the 10 seconds this one waits (the busy timeout of the store) and was not done. The schema was not checked and nothing was changed. Start again once that process has finished its change.
```

**It refuses a database from the future.** An older build does not open a database
that a newer build has migrated. This was tried on a scratch database with a version
row one higher than the build knows:

```text
MigrationError database schema is version 8 but this build of Trailgrep only knows version 7; upgrade Trailgrep instead of opening this database with an older build
```

That is why going back needs the backup.

The version also stands for what a build keeps in the database without a migration.
Some tables are made when they are first used: the alerts that wait to be sent, and
the events for the built-in indexes that a server could not write when it stopped. A
build that knows nothing of them would open the database and leave them where they
are. Version 6 came with them, so the code from before it does not open a database
that the current code has started on. This was tried with that older code on a data
directory where the current code had kept three usage events at its stop: it ended
with the message above, naming version 6 and version 5, and wrote nothing.

**It starts the services.** A service that fails to start is listed under
`services.missing` in `GET /v1/status` and the reason is in the server log. The rest
of the server still runs.

## What the restart interrupts

Trailgrep is one process, so an upgrade is a short outage. What that means for each part:

| Part | During the restart | Afterwards |
|---|---|---|
| Files in object storage | Wait in the bucket | Ingested when the server is back. The record of ingested files prevents doubles |
| API pull collectors | Do not run | Continue from their stored cursor |
| HTTP push and HEC | Senders get connection errors | Nothing is recovered by Trailgrep. The sender must retry or buffer. See [HTTP push](../ingestion/http-push.md) |
| Searches and the web app | Fail | Work again. Sessions survive, because they are in the database |
| Running query jobs | Lost | Listed as lost. Run them again |
| Stream rules | Not evaluated | Their per-minute buckets are stored in `detect.db` and read back, so a rule goes on from what it counted when the server starts within 30 minutes of the stop. After a longer outage the stored buckets are not used: the rule starts empty, and until its buckets cover its window again it is evaluated by a query against the index. Evaluations that were missed are not run again |
| Scheduled and correlation rules | Not evaluated | Evaluate the windows they missed, oldest first, as far back as `detect_catch_up_seconds` (one day by default), then go on as usual |
| Alert deliveries not yet sent | Wait in the metadata store, where each alert is written when it is accepted for delivery. A clean stop gives the worker 5 seconds to send what is queued and every open digest | The server that starts next sends what still waited: the queued alerts, the open digests with the window they had, and the summaries of a rate limit. After a kill, a message that a destination had accepted just before can arrive a second time, with the same idempotency key. See "After a restart" in [Alert destinations](../detections/sinks.md) |
| Health history | Lost | Starts again |

> **Warning** After the restart a stream rule is evaluated for the current time only.
> It looks back as far as its `window`. An event from the outage is counted only when
> the server reads it less than one hour after it happened; an older one is indexed
> and no stream rule counts it. A stop that is not clean (a crash, a kill, a power
> loss) can also lose the matches counted after the last write of the buckets, which
> happens every 15 seconds. After an outage, run a
> [backtest](../detections/testing-rules.md) of your important stream rules over the
> gap and look at what it reports. Scheduled and correlation rules do not need that
> for a gap shorter than `detect_catch_up_seconds`. See
> [Rule health](../detections/rule-health.md) for what was caught up.

> **Note** The restart behavior of stream rules was tested by starting, stopping and
> starting the detection service on one data directory, and on a copy of the files as a
> crash leaves them. It was not rehearsed by stopping and starting a real server
> process.

Keep the outage shorter than 30 minutes so that stream rules keep their buckets, and
upgrade outside the hours when a missed detection would hurt most.

## After the upgrade

| Check | Expect |
|---|---|
| `GET /healthz` | 200 |
| `version` in `GET /v1/status` | The new version |
| `store.schema_version` | The same or higher than before, never lower |
| `services.missing` and `routes.skipped` | Nothing new compared with before the upgrade |
| `GET /v1/health` | `ok`, or the same warnings as before |
| `scheduler.jobs` in `GET /v1/status`, a few minutes later | `runs` rising, `failures` at 0 |
| [Source health](../ingestion/source-health.md) | Sources return to `healthy` as the backlog is ingested |
| [Rule health](../detections/rule-health.md) | No rule in `error` |

Then bring the shipped content up to date. A new version does not change what you have
installed:

- **Rule packs.** Compare and upgrade the installed packs. See
  [Rule packs](../detections/rule-packs.md).
- **Built-in dashboards.** An installed copy stays as it is. Install again with
  `{"replace": true}` to take the shipped version, which overwrites your changes to
  that copy. See [Dashboards](../dashboards/index.md).

- **Threat feeds with a placeholder.** A `${NAME}` in a feed now reads only the
  variables that a secret reference may read: by default the names that start with
  `TRAILGREP_SECRET_`. A saved feed that names another variable, such as `${FEED_KEY}`,
  stops being fetched after the upgrade: its `status` is `failed`, `last_error` names
  the placeholder, and its lookup table stays as the last fetch left it. Add the name
  to the allowed names of secret references ([Secrets](../admin/secrets.md)) and
  restart, or rename the variable and change the feed. See
  [Threat feeds](../ingestion/threat-feeds.md).

## Go back

1. Stop the server.
2. Deploy the previous version.
3. If the new version migrated the database (`store.schema_version` went up), restore
   the databases from the backup you made in step 2 of the procedure, with
   `trailgrep restore <file> --force`. The previous version refuses the migrated
   database. Run the restore with the previous version: `trailgrep restore` itself
   refuses a backup whose database is newer than the build knows.
4. Start the server and run the checks above.

Going back with a restored database loses what happened in between: alerts, case notes
and edits. Files ingested in between are ingested again. See
[Backup and restore](backup-and-restore.md).

## Limits

- **No upgrade without an outage.** One process serves the API, ingests and evaluates
  rules. There is no rolling upgrade.
- **No downgrade of the database.** Migrations go forward only.
- No upgrade between two released versions has been performed yet: one version
  exists. What this page says about migrations was checked against the store code and
  its tests, and the refusal of a newer database was tried on a scratch file.
- `connections.db` and `reports.db` have no migration record of their own.
- There is no maintenance mode that drains ingestion before a stop. A file that is
  half ingested when the server stops is picked up again; see
  [Replay and exactly-once behavior](../ingestion/replay.md).
