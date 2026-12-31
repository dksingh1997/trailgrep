---
title: Backup and restore
description: Back up the files that hold Trailgrep's state with one command, restore them, and rebuild a lost index from your raw logs.
order: 50
---

# Backup and restore

Trailgrep's own state is small: a few database files and one key. The events are in the
index, and the index can be rebuilt from the raw logs in your buckets. `trailgrep backup`
copies the databases into one file while the server runs, and `trailgrep restore` puts
them back. This page says what the file holds, what it does not hold, and what each
kind of restore brings back. The section "What was rehearsed" says exactly what was
run.

The commands for each install path (Docker volumes, EFS, Kubernetes) are in
[Upgrade and back up](../getting-started/upgrade-and-backup.md). This page is about
what the files contain and what happens after a restore.

## The shortest example

Write a backup of the data directory `/srv/data`, on the machine that holds it:

```bash
mkdir -p /srv/backups
trailgrep --data-dir /srv/data backup /srv/backups/trailgrep-backup.tar.gz
```

```text
Backup written to /srv/backups/trailgrep-backup.tar.gz (8.6 KB).
  trailgrep.db                      589.8 KB  sha256 88aaec9f3a482525
Store schema version 7, Trailgrep 0.1.0.
Not in the backup: 1 other file in the data directory (24 B), such as lookup table files. Copy them separately.
Not in the backup: the secret key. Without TRAILGREP_SECRET_KEY the saved credentials in this backup cannot be read.
```

Check the file at any time, without writing anything:

```bash
trailgrep restore /srv/backups/trailgrep-backup.tar.gz --check
```

```text
The backup /srv/backups/trailgrep-backup.tar.gz is complete: written 2026-12-24T07:14:21Z by Trailgrep 0.1.0, store schema version 7.
  trailgrep.db                      589.8 KB  sha256 88aaec9f3a482525
```

Both outputs are real. They come from the command run on the data directory of a small
test server that had one user and one API key; the folder names are replaced.

The check holds the file to everything a restore holds it to: the checksums, SQLite's
integrity check, the manifest, and the store schema this build can open. A file it
calls complete is one that `trailgrep restore` takes into an empty data directory. A
backup written by a newer Trailgrep fails the check with exit status 1, as it fails
the restore. The index prefix is a matter of where you restore, not of the file: for
another prefix the check passes and prints a warning that says a restore refuses the
backup there.

## The backup command

`trailgrep backup <file>` works on the data directory itself, so run it on the machine
that holds it, as the user the server runs as. It refuses to work through
`--api-url`.

- It finds every SQLite database in the data directory, in sub-folders too, by the
  first bytes of the file. A database a later version adds is therefore included
  without a change to the command.
- It follows links. A database that was moved to another disk and linked back, and a
  database in a folder that was, is in the backup under the name it has in the data
  directory, as the server opens it. A restore writes it as a file of its own. A link
  that leads back to a folder it is in is not walked again. A link that leads nowhere,
  as when a disk is not mounted, stops the command: what it led to may have been a
  database.
- A file that has the name of a database has to be one. That is a file named
  `trailgrep.db`, `detect.db`, `reports.db`, `connections.db` or `ingest.db`, and a
  file whose name ends in `.db`, `.sqlite` or `.sqlite3`, anywhere in the data
  directory. When such a file does not start as a SQLite database does, or is empty,
  the command stops, names it and writes nothing: it is a database that is damaged,
  and a backup without it would still pass its check. The same holds for a file of any
  name whose first sixteen bytes were overwritten while the rest of a database's
  header is still there, for a `-wal`, `-shm` or `-journal` file of such a name whose
  database is gone, and for a folder or a pipe that has such a name. Restore the data
  directory from the last good backup, or move the file out of the data directory when
  it is something else.
- It stops, names the file or the folder and writes nothing when it cannot read one in
  the data directory: such a file may be a database, and a backup without it would
  still pass its check. Make it readable to the user that runs the backup, or move it
  out of the data directory. The `lost+found` folder of a volume is passed over.
- It copies each one with SQLite's online backup. The server may keep running, and
  each copy is the database as it was at one moment.
- It runs SQLite's integrity check on each copy. A copy that fails stops the backup
  and nothing is written.
- It lists the data directory again after the copies and takes a database that
  appeared meanwhile. After five such passes with new databases each time it stops.
- It writes the copies and a manifest into one `tar` file, compressed unless the name
  ends in `.tar`. Then it reads that file back and checks it as
  `trailgrep restore --check` does, and has it written to the disk. Only then does the
  file appear under its name, with permissions that let only its owner read it.
- It refuses to replace a file that exists. Pass `--force` to replace it.
- With `--force` it still refuses to replace a backup that holds a database the new one
  would not hold, and names that database. The earlier backup is then the last one
  that has it. When the database was removed on purpose, move the earlier backup to
  another name or write the new one to another file.

Whenever the command stops, the file that was under the name before is unchanged.

The manifest (`manifest.json` in the file) records the Trailgrep version, the SQLite
version, the version of the store schema, the databases the data directory held
(`databases_found`), and for each database its size, its SHA-256 checksum and its own
schema version. `trailgrep backup <file> --json` prints it.

It also records `engine_index_prefix`: what the deployment puts before its index names
in the engine (`TRAILGREP_ENGINE_INDEX_PREFIX`, by default `trailgrep-`). The events are not
in the backup; they stay in the engine under that prefix, so the prefix says where a
restored server must look for them. For a deployment that sets its own, the command
prints one more line:

```text
Index prefix acme-prod-: the events of this deployment are in the engine under acme-prod-<name>. Restore with TRAILGREP_ENGINE_INDEX_PREFIX=acme-prod-.
```

What the file never holds:

| Not in the backup | Why | What to do |
|---|---|---|
| `TRAILGREP_SECRET_KEY` | A backup with its key would reveal every stored credential | Keep the key in a secret store, apart from the backups |
| Other files in the data directory, such as lookup table files and collected objects | They are not databases. The command counts them and says so | Copy the folder, or keep the object store in a bucket |
| The events in the index | They are in the engine's storage | See "The index was lost" below |
| `intake-spool/`, the syslog lines a listener could not store when it stopped | They are events on their way, and a line leaves the folder as soon as it is stored. A copy of the folder that is restored later would store lines a second time | Leave the folder in the data directory. The next start stores the lines. Do not put an older copy of it back |
| A `replaced-` folder left by an earlier restore | It is the state a restore replaced | Delete it when the restore is confirmed |

To run a backup every night on a Linux host, the repository has a systemd timer in
`deploy/systemd`. It was checked by tests and never run under systemd.

### Refresh a recovery copy

Run one supervised command for each recovery file. Choose an existing destination
directory on a separate disk, outside the live data directory. The following command
replaces the named archive, so reserve that path for this server.

```bash
trailgrep backup --data-dir /srv/trailgrep --every 300 --force /recovery/latest.tar.gz
```

The command takes the first snapshot immediately, reopens the archive, checks the
database checksums and SQLite integrity, and syncs the file before publishing it by
rename. If verification fails, or a database of the data directory cannot be copied,
the last good file stays in place. Failures go to standard error. Each attempt is
followed by the requested delay. Monitor the age of the last successful snapshot and
keep historical copies as well.

Recovery is manual. Stop both server processes, check the archive with
`trailgrep restore /recovery/latest.tar.gz --check` and follow the restore procedure
below. Changes since the snapshot can be lost. Keep the secret key, lookup files and
engine data separately. Each SQLite file has its own snapshot time.

### Without the command

The command does what these lines do by hand, for one database:

```bash
sqlite3 /srv/data/trailgrep.db ".backup '/srv/backups/trailgrep.db'"
sqlite3 /srv/backups/trailgrep.db "PRAGMA integrity_check;"
```

```text
ok
```

These were run with `sqlite3` 3.43 against the data directory of a running test
server.

## The restore command

`trailgrep restore <file>` checks the whole file before it writes anything, then puts
the databases into the data directory.

```bash
trailgrep --data-dir /srv/new-data restore /srv/backups/trailgrep-backup.tar.gz
```

```text
Restored 1 database into /srv/new-data from a backup written 2026-12-24T07:14:21Z.
  trailgrep.db                      589.8 KB  sha256 88aaec9f3a482525
Keys, users and roles are as of the backup's time, 2026-12-24T07:14:21Z: 4 API keys and 6 users.
The data directory held no store, so nothing says what was revoked or removed since then. The keys and users of the backup are held: no API key, password, single sign-on connection or SCIM token of the backup signs in until an administrator releases them.
Not held: the administrator key of the environment (TRAILGREP_ADMIN_API_KEY), what is made after the restore, and the tokens of push receivers, which take events as before. A receiver token that was replaced or removed after the backup is accepted again: look through the connections.
Look through them on this machine (trailgrep keys list, trailgrep users list) or with the administrator key of the environment, take away what should stay away (trailgrep keys revoke, DELETE /v1/users/{id}), then release them: trailgrep admin acknowledge-restore. Until then the status of the server is degraded.
To take the keys and users of the backup as they are instead, restore again with --force --credentials-as-of-backup.
Every session of the backup was ended (3): people sign in again.
Start the server with the same TRAILGREP_SECRET_KEY as the server the backup came from.
```

The lines about keys, users and sessions are explained under "Keys, users and
sessions after a restore" below.

It refuses, and changes nothing, when:

- the data directory is not empty and `--force` was not given;
- the file is not a Trailgrep backup, or a database in it does not match the checksum or
  the size in the manifest, or fails SQLite's integrity check;
- the file does not agree with its manifest: the manifest names a database the file
  lacks, the file holds one the manifest does not name, a database is there twice, or
  the manifest says the data directory held a database that is not in the file;
- the file names no database, or holds no `trailgrep.db`;
- the backup was written by a newer Trailgrep: its store schema is newer than this build
  knows. The version is read from the database in the file, not only from the
  manifest;
- the backup was made under another index prefix than `TRAILGREP_ENGINE_INDEX_PREFIX`
  says where you run the command, and `--force` was not given;
- another restore is at work in the same data directory;
- with `--force`: a file or a folder in the data directory cannot be read, or a link in
  it leads nowhere (it may be or hold a database of the state to replace), or a
  database to move aside is on another file system, behind a link.

A data directory that is in use answers:

```text
trailgrep: The data directory /srv/data is not empty (it holds lookup-assets.csv, trailgrep.db, trailgrep.db-shm and more). Restoring would replace a server's state. Restore into an empty folder, or stop the server and pass --force; what is replaced is then kept in a replaced-<time> folder inside the data directory.
```

With `--force`, every database of the data directory is moved, with its `-wal` and
`-shm` files, into a `replaced-` folder inside the data directory: the databases the
backup replaces, and those it does not hold. A database that was first written after
the backup was made would otherwise stay in use beside the restored ones, and the
server would start in a state that never existed. The command names each database it
moved that is not in the backup. A damaged database and a link to one are moved the
same way. Other files are left where they are.

The folder is a new one every time: `replaced-<time>`, and `replaced-<time>-2` and so
on when that name is taken, as for a second restore in the same second or a restore
that is run again after one that failed part way. What an earlier restore set aside is
never written over:

```text
Restored 1 database into /srv/data from a backup written 2026-12-24T07:14:21Z.
  trailgrep.db                      589.8 KB  sha256 88aaec9f3a482525
What was there before is in /srv/data/replaced-20261224T071421Z. Delete it when the restore is confirmed.
Nothing took access away since the backup: no API key, user, role or group of it was revoked, removed or narrowed in the store that was there.
Every session of the backup was ended (3): people sign in again.
Start the server with the same TRAILGREP_SECRET_KEY as the server the backup came from.
```

> **Warning** Stop the server before a restore with `--force`. The command does not
> check that no server has the databases open.

A backup of a deployment with the prefix `acme-prod-`, restored where the environment
says `qs3-`, answers:

```text
trailgrep: /srv/backups/trailgrep-backup.tar.gz was made by a deployment whose indexes are named acme-prod-<name> in the engine, and this environment says qs3- (TRAILGREP_ENGINE_INDEX_PREFIX). A server restored this way would know its indexes and find none of their events, which stay in the engine under acme-prod-. Nothing was restored. Set TRAILGREP_ENGINE_INDEX_PREFIX=acme-prod- and restore again, or pass --force to restore under the other prefix anyway.
```

With `--force` the databases are restored and the command ends with a warning that the
prefixes differ. `trailgrep restore <file> --check` prints the same warning without
writing anything, and adds that a restore refuses the backup in that environment. A
backup made before the prefix was recorded is restored without this check.

A backup from an older Trailgrep is accepted. The command brings the store
(`trailgrep.db`) to the schema of this build, because it writes a note into it (the
next section); the server does the same for the other databases when it starts. See
[Upgrading](upgrading.md).

### The note a restore leaves

A restored store is older than what is around it. The events stayed in the search
engine, the keys you handed out stayed with their holders and the buffers of pushed
events stayed on the disk, and all of them went on after the backup was written. So
the command writes a note into the store it restores, before the store gets its place
in the data directory. A server never opens a restored store that has no note.

The note is the setting `server.restored`:

```bash
curl http://127.0.0.1:8280/v1/settings/server.restored -H "Authorization: Bearer $API_KEY"
```

```json
{
  "name": "server.restored",
  "value": {
    "restored_at": "2026-12-24T11:00:00.000000Z",
    "backup_made_at": "2026-12-24T10:00:00Z",
    "backup": "trailgrep-backup.tar.gz",
    "by": "operator@example.com",
    "open": ["holds", "retention", "deletions", "audit", "credentials", "buffers"],
    "settled": []
  },
  "version": 1,
  "updated_at": "2026-12-24T11:00:00.000000Z"
}
```

`by` is the account that ran the command, as its environment names it: `SUDO_USER`
when the command ran under `sudo`, otherwise `LOGNAME` or `USER`. `open` names the
parts of the server that still have to compare the restored store with what happened
since the backup:

| Part | What it compares the store with |
|---|---|
| `holds` | Legal holds placed or released since the backup. Settled when every index was asked for the mark of a hold |
| `retention` | Retention periods changed since the backup. Settled when every period was compared with the engine's |
| `deletions` | Deletions the backup lists as pending. Settled when the server has counted them |
| `audit` | Audit events the backup still had to write to the audit log |
| `credentials` | Keys, sessions and users revoked, ended or deleted since the backup |
| `buffers` | Accepted events in push buffers that the restored databases do not name |

A part that has done its work goes from `open` to `settled`, with the time. Until the
last one has, `GET /v1/health` lists a warning of the kind `restore_unsettled` that
names the open parts; see [Health](health.md). The setting can be read like any other.
It cannot be written or deleted: `PUT` and `DELETE` answer 400, so that nobody ends the
wait of a part by hand. `trailgrep restore --json` prints the note it left as `note`.

A data directory that was restored with a release from before this note has none.
Nothing waits on such a store and health says nothing: the server cannot tell it from
one that was never restored. If no server was started on it yet, restore it again with
this release.

### Keys, users and sessions after a restore

The store of a backup holds every API key, user, role and session as they were when
the backup was written. What was taken away since is not in it: a key that was revoked
because it leaked, a colleague who left and was deleted. The command does not let them
back in without a word. It does the following in the copy of the store, in one
transaction with the note, before the copy gets its place.

**Over a data directory that still holds the store of the workspace** (`--force`),
what took access away since the backup stays taken away, and the command lists it one
line each:

```text
Restored 1 database into /srv/data from a backup written 2026-12-24T07:14:21Z.
  trailgrep.db                      589.8 KB  sha256 88aaec9f3a482525
What was there before is in /srv/data/replaced-20261224T071421Z. Delete it when the restore is confirmed.
What took access away since the backup stays taken away (2):
  API key ci-sync (key_01makqwh80vpyt4a1veysj62ws) of ann@example.com: revoked since the backup; it stays revoked.
  User bo@example.com (usr_01makqwh80n80tn3hb3zddsx10): deleted since the backup; the account stays deleted.
To get these back, restore again with --credentials-as-of-backup.
Made since the backup and not in it, so gone: 1 API key.
Every session of the backup was ended (3): people sign in again.
Start the server with the same TRAILGREP_SECRET_KEY as the server the backup came from.
```

This covers an API key, a user, a role, a group, a SCIM token and a single sign-on
connection that was deleted; a user that was disabled; a role that a user, a group or
a key lost; a role or the data scope of a service account that was narrowed; a key
whose expiry was moved earlier or whose address ranges were narrowed; a password that
was changed; and two-step sign-in that was set up or changed. The restore only takes
away: a role that was given since the backup, like a key that was made since, is not
in the backup and is gone. Each removal is a change of the store with its own audit
event, under the actor `restore`.

The store that is in the data directory is only compared with when it is the
workspace of the backup at a later time. A store of another workspace, or an earlier
state of this one (it was itself restored from an older backup), lacks keys of the
backup because it never had them, and nothing is taken away on its word. The command
says why it did not compare.

**With `--credentials-as-of-backup`** the keys, users and roles are left exactly as
the backup has them, for someone who restores in order to get a deleted user back.
The command lists what came back:

```text
Keys, users and roles are exactly as the backup has them, as of 2026-12-24T07:14:21Z (--credentials-as-of-backup): 4 API keys and 6 users.
What was taken away since the backup is back (1):
  User bo@example.com (usr_01makqwh80n80tn3hb3zddsx10): deleted since the backup; the account is back.
Look through them, then acknowledge it: trailgrep admin acknowledge-restore. Until then the status of the server is degraded.
```

Nothing is held then, also where there is no store to compare with: the flag is the
decision of whoever restores.

**Into an empty data directory**, or over one whose store cannot be read or is not
compared with, nothing says what was taken away since the backup. This is the restore
on a new machine. A key that was revoked after the backup because it leaked is in the
backup like every other key, and the command cannot tell which one it is. So the keys
and users of the backup are held until an administrator has looked through them:

```text
Keys, users and roles are as of the backup's time, 2026-12-24T07:14:21Z: 4 API keys and 6 users.
The data directory held no store, so nothing says what was revoked or removed since then. The keys and users of the backup are held: no API key, password, single sign-on connection or SCIM token of the backup signs in until an administrator releases them.
Not held: the administrator key of the environment (TRAILGREP_ADMIN_API_KEY), what is made after the restore, and the tokens of push receivers, which take events as before. A receiver token that was replaced or removed after the backup is accepted again: look through the connections.
Look through them on this machine (trailgrep keys list, trailgrep users list) or with the administrator key of the environment, take away what should stay away (trailgrep keys revoke, DELETE /v1/users/{id}), then release them: trailgrep admin acknowledge-restore. Until then the status of the server is degraded.
To take the keys and users of the backup as they are instead, restore again with --force --credentials-as-of-backup.
```

What is held, and what that means:

| Held until the release | What its holder gets |
|---|---|
| Every API key of the backup, also the keys of service accounts | `401` with the code `credentials_held` on every route |
| Every user of the backup, for sign-in with a password and through single sign-on | `401` `credentials_held` for the right password; a wrong password is answered as always |
| Every single sign-on connection of the backup | Nobody is signed in and no account is made through it; the sign-in page shows the reason |
| Every SCIM token of the backup | `401` with the reason in `detail`; nothing is provisioned |

```json
{
  "error": {
    "code": "credentials_held",
    "message": "This API key is held. The workspace was restored from a backup made 2026-12-24T07:14:21Z, and nothing says what was revoked or removed after that backup, so no API key, password, single sign-on connection or SCIM token of the backup signs in until an administrator has released them: `trailgrep admin acknowledge-restore` on the server, or POST /v1/admin/restore/acknowledge with the administrator key of the environment (TRAILGREP_ADMIN_API_KEY)."
  }
}
```

Only the holder of a credential that is otherwise good is told so. A key that does
not exist and a wrong password get the answer they always got. Each refusal is in the
audit log like any refused sign-in (`auth.api_key`, `auth.login`, `auth.sso`,
`auth.scim`), with the reason `held since a restore`. A program that sends events
with an API key is refused like every other holder of one and has to send them again
after the release.

Not held:

- **The administrator key of the environment**, `TRAILGREP_ADMIN_API_KEY`, as the
  server was started with it. It does not come out of the backup, and it is the way in
  through the API while the hold stands. A server that is started without the
  variable, or with another key, holds the key that the old environment gave like any
  other key of the backup.
- **What is made after the restore**: a user, a key, a connection or a token that the
  administrator makes while the hold stands works at once.
- **The tokens of push receivers.** A receiver takes events with the token of the
  backup as before, because a sender that is refused has to keep its events, and the
  token lets nobody read anything. A token that was replaced or removed after the
  backup is therefore accepted again: look through the connections and rotate the
  token of one that should not receive (see "The token" in
  [HTTP push](../ingestion/http-push.md)).
- **What the processes of a cluster use among themselves.** Search and ingest nodes
  sign with `TRAILGREP_CLUSTER_KEY`, and `/metrics` is read with
  `TRAILGREP_METRICS_TOKEN`. Both are in the environment and not in the backup.

Roles and groups are as of the backup, like the settings. Nobody presents a role: it
takes effect when a held key or a held user is let in.

First-run setup stays closed while the accounts are held. The workspace has its
administrators; they wait.

Look through the keys and users, take away what should stay away, then release the
rest. On the server this needs the data directory and no key:

```bash
trailgrep --data-dir /srv/new-data keys list
trailgrep --data-dir /srv/new-data users list
trailgrep --data-dir /srv/new-data keys revoke key_01makqwh80vpyt4a1veysj62ws
trailgrep --data-dir /srv/new-data admin acknowledge-restore
```

```text
Acknowledged: the keys, users and roles of the backup made 2026-12-24T07:14:21Z, restored 2026-12-24T09:02:10Z, were looked at. Released, and no longer held: 3 API keys and 6 users.
```

Through the API, with the administrator key of the environment (or a key made since
the restore, for example with `trailgrep keys create` on the server):

```bash
curl -X DELETE http://127.0.0.1:8280/v1/users/usr_01makqwh80n80tn3hb3zddsx10 -H "Authorization: Bearer $TRAILGREP_ADMIN_API_KEY"
curl -X POST http://127.0.0.1:8280/v1/admin/restore/acknowledge -H "Authorization: Bearer $TRAILGREP_ADMIN_API_KEY"
```

A user is deleted through the API; the command line has no command for it. What was
deleted or revoked while the hold stood stays so after the release. The release is
one step for all that is left: from that moment every key and user of the backup
signs in, in every server process on the data directory, without a restart. A user
whose password is set anew while the hold stands is still held until the release.

The hold is kept in the restored store, so it is the same for every process, after a
restart and after a server that was killed. A second restore over a store whose
keys and users were never released is held too, whatever that store says. A store
that an earlier release restored into an empty data directory, and that nobody
acknowledged, is held from the moment this release is started on it; in such a store
nothing says where the backup ends, so what is made before the release waits with
it, and the administrator key of the environment works.

In all of these cases, held or not, the part `credentials` of the note stays open.
`GET /v1/status` answers `degraded` with the reason `restore.access`, which says
whether the keys and users are held and how to release them; Home lists it for an
administrator and `GET /v1/health` names the part and says the same, until an
administrator has looked through the keys, users and roles and says so:

```bash
trailgrep admin acknowledge-restore
```

```bash
curl -X POST http://127.0.0.1:8280/v1/admin/restore/acknowledge -H "Authorization: Bearer $API_KEY"
```

The route needs the permission `settings:write` and a caller who is not held. It
answers `acknowledged` (false, with nothing changed, when nothing waited) and
`restore`: what the last restore did with access, with `held` and, after a release,
`released`: how many API keys, users, SCIM tokens and single sign-on connections it
let in. The audit log gets `workspace.restore_acknowledged` with who did it and the
same numbers. When the keys, users and roles were compared and carried over, the part
is settled by the restore itself and nothing waits.

**Every session of the backup is ended at restore, always.** People sign in again.

**The restore is in the audit log**: one event `workspace.restored`, written into the
restored store by the command, with the name of the backup and when it was made, who
ran the command, how many keys, users and roles the store holds, what was carried
over or brought back, and whether `--credentials-as-of-backup` was given. It is
written once, whatever happens to the server at its first start. See
[The audit log](../admin/audit.md).

`trailgrep restore --json` prints all of this as `access`.

The sign-in settings (the setting `auth`), the role mapping of SCIM and what a single
sign-on connection gives are instructions an administrator wrote. They are as of the
backup and are not compared: look at them after a restore.

## What holds state

| What | Where | Holds | If lost |
|---|---|---|---|
| `trailgrep.db` | The data directory | Users, roles, hashes of API keys, rules, alerts, cases, sinks, dashboards, saved queries, lookup tables, settings, the audit backlog, usage counters | Everything you configured and every alert and case |
| `connections.db` | The data directory | Which files were ingested, collector cursors, backfill progress, per-connection counters | Trailgrep no longer knows what it ingested. See "Restore" |
| `detect.db` | The data directory | When each rule last ran, rule versions, overrides, maintenance windows, what first-seen rules remember, the records of checks of past data, and the per-minute counts of streaming rules with up to five sample events each | Streaming rules start with empty counts and no rule evaluates the windows it missed. The history of rule versions is gone. Overrides and maintenance windows must be entered again |
| `reports.db` | The data directory | The log of report runs | The history of report runs |
| The secret key | Your secret store, given as `TRAILGREP_SECRET_KEY` | The key that encrypts inline secrets | Inline secrets in `trailgrep.db` cannot be read and must be entered again |
| The index | The engine's storage: a bucket or a local folder | The events | Search is empty until you ingest again from the raw logs |
| Collected objects | The object store of the deployment, by default `objects/` in the data directory | Events fetched by API pull collectors | Events from vendor APIs that the vendor may no longer serve |
| Kept syslog lines | `intake-spool/` in the data directory, only while lines wait | The lines a [syslog listener](../ingestion/forwarders/syslog.md) could not store when it stopped, until the next start stores them | Those lines |
| Raw logs | Your buckets | The source of everything | Not Trailgrep's to lose. Trailgrep only reads them |

The databases use write-ahead logging: next to each `.db` file there is a `-wal` and a
`-shm` file while the server runs.

> **Warning** Do not copy a `.db` file with `cp` while the server runs. Without its
> `-wal` file the copy can miss recent changes or be damaged. Use `trailgrep backup`, or
> stop the server and copy the whole data directory.

Three things deserve attention:

- **Back up `trailgrep.db` and `connections.db` together**, from the same moment. One
  without the other restores a state that never existed. `trailgrep backup` copies them in
  one run, one after the other, so they are seconds apart at most.
- **Keep the secret key apart from the backup.** The backup holds hashes of API keys
  and encrypted secrets. Whoever has both the backup and the key can read the secrets.
  See [Secrets](../admin/secrets.md).
- **Collected objects are the only raw copy of API-pulled events.** Logs that Trailgrep
  reads from your buckets can be read again. Events that a collector pulled from a
  vendor API exist only in the object store. Put that store in a bucket with
  versioning, or back the folder up.

## How often

`trailgrep.db` changes with every alert and every edit. A daily backup loses at most a
day of alerts, case notes and rule changes. The events themselves are not at risk:
they are in the index and in your raw logs.

Rules, dashboards and other configuration can also be kept as files in git, which
gives history as well as a backup:

| What | How |
|---|---|
| Rules | Keep them in a repository and deploy with a sync. See [Detection as code](../detections/detection-as-code.md) |
| Dashboards | `GET /v1/dashboards/{id}/export`, and `POST /v1/dashboards/import` to load |
| Cases | `GET /v1/cases/{id}/export` for a record of one case. See [Cases](../triage/cases.md) |

Alerts, users and API keys have no export for re-import. For those, the database
backup is the only copy.

## Restore

### The databases were lost, the index survived

1. Stop the server.
2. Run `trailgrep restore <file>` for the data directory. On a new machine the folder is
   empty. Where an old state is still there, add `--force`; every old database, also
   one the backup does not hold, is moved aside with its `-wal` and `-shm` files.
3. Start the server with the **same** secret key as when the backup was made.
4. Check `GET /v1/status`, or run `trailgrep status`: `status` is `ok`,
   `store.schema_version` is the version you expect and `services.missing` is empty.
   A status of `degraded` names the fault under `reasons`: a service that did not
   start or runs without its state file (`services.failed`, `services.impaired`), or
   stored secrets that the secret key of step 3 cannot read
   (`store.secrets_unreadable`). `trailgrep doctor` fails on the same faults. The
   status is also `degraded`, with the reason `restore.access`, while keys, users and
   roles are as of the backup and wait for an administrator. After a restore into an
   empty folder they are held until then: only the administrator key of the
   environment signs in. Look through them, take away what was revoked since the
   backup, and release them with `trailgrep admin acknowledge-restore`; see "Keys,
   users and sessions after a restore" above.
5. Check `GET /v1/health`. Under `lifecycle.items` it names the parts that have not
   settled since the restore (`restore_unsettled`), until the last one has.

What to expect afterwards:

- Alerts, cases and edits made after the backup are gone.
- Everyone signs in again: every session of the backup is ended.
- API keys, users and roles that were revoked, removed or narrowed after the backup
  stay so when the restore replaced the store of the workspace, and the command lists
  them. Restored into an empty folder they are as of the backup and held: no key and
  no user of the backup signs in until an administrator has released them. With
  `--credentials-as-of-backup` they are as of the backup and work. In both cases the
  status is `degraded` until an administrator has acknowledged it. Keys and users
  made after the backup are gone.
- The audit log holds one event `workspace.restored` for the restore.
- **No event is removed on the word of the backup.** The events stayed in the search
  engine, and the restored databases are older than they are. In its first minute,
  and before it removes anything, the server compares the two. `trailgrep restore`
  and `trailgrep restore --check` say the same in short:
  - A legal hold that was placed after the backup is put back from the mark the
    built-in engine keeps with the index, and audited as recovered. Quickwit keeps no
    such mark: place those holds again. A hold that was released after the backup is
    on again; release it again.
  - A retention period that was made longer or taken off after the backup stays as
    the engine holds it. The index shows what the backup asked for; the shorter
    period needs `confirm`, as always.
  - A deletion the backup holds as pending is not sent again. It waits, with its
    events hidden, until an administrator sends it again or ends it.

  Until these comparisons have run, no old event is removed and no deletion is
  sent, and `GET /v1/health` names what is open (`restore_unsettled`) and what
  waits for a decision (`retention_restored`, `deletion_waiting`). The details are
  in [Data lifecycle](../admin/data-lifecycle.md).
- Files that were ingested after the backup are ingested **again**, because the
  restored `connections.db` does not know them. The index then holds those events
  twice. To avoid it, back up often, or accept duplicates for that span.
  See [Replay and exactly-once behavior](../ingestion/replay.md).
- API pull collectors resume from the cursor in the backup and fetch that span again.
- Events that a push receiver accepted after the backup are in buffer files that the
  restored `connections.db` does not name. Each push connection looks through its
  folder at its first run, before it indexes anything, and asks the index about every
  file the restored database does not call done. What the index holds is not indexed
  again, and the rest is indexed. The part `buffers` of the restore note stays open
  until every push connection that is not paused has done so. See
  [Landed objects](../ingestion/landed-objects.md).
- A push request that was **not** accepted after the backup is not indexed by the
  restore. A request that was answered 503, or whose process was killed before it
  was accepted, may have left its file in the object store. That file is under
  `arriving/` and never got a key under `collect/`, and this is what the look goes
  by, not the database: the restored `connections.db` knows nothing of the file and
  does not need to. The sender sends the request again, before or after the restore,
  and the events are stored once.
- Two things can still put pushed events into the index twice:
  - A process that was killed in the moment after a request was accepted and before
    its sender got the 200. The sender sends the request again. This is the
    at-least-once of every push, with or without a restore; the server keeps the
    moment as short as it can, and a restore neither adds to it nor removes it.
  - A file that an earlier version left under `collect/` for a request it did not
    accept. The upgraded server removes such a file while it runs on the database
    that knows of it. Restore an older backup only after that, or the file is taken
    for an accepted one. See "Files of an earlier version" in
    [Landed objects](../ingestion/landed-objects.md).
- The stored counts of streaming rules are used only when the backup was written at most
  30 minutes before the server starts. From an older backup they are discarded, and each
  streaming rule starts empty and is evaluated by a query against the index until its
  counts cover its window again. See
  [The detection engine](../overview/detection-engine.md).

### The index was lost, the databases survived

The restored or surviving `connections.db` says that every file was already ingested.
A backfill on the existing index rule therefore ingests nothing. In the rehearsal it
reported 0 objects and the index stayed empty.

To rebuild:

1. Note the settings of each index rule: `GET /v1/index-rules/{id}`.
2. Delete the index rule.
3. Create it again with the same settings. A new rule starts with no record of
   ingested files.
4. Start a backfill for the new rule: `POST /v1/backfills`.

In the rehearsal, the new rule's backfill ingested the file again and a count over the
index returned all five events. The alerts in `trailgrep.db` were unchanged.

> **Warning** Do step 2 before step 3. Two index rules that read the same files into
> the same index each ingest every new file, and the index then holds every event
> twice.

A rebuild is metered as ingest, like any backfill. Only as much history comes back as
your raw logs still hold. It raises no alerts for the history it loads: rules run on
events as they arrive. Plan the range and the load with
[Backfill](../ingestion/backfill.md).

### Everything was lost

Install again, restore the databases, start the server with the same secret key, then
rebuild each index as above.

### Only the secret key was lost

The server starts and everything works except what needs an inline secret: sinks and
connections whose credentials are stored in `trailgrep.db`. Enter those secrets again.
Secrets given as references to an outside secret store are unaffected. See
[Secrets](../admin/secrets.md).

## Rehearse a stopped local deployment

From a checkout with Python 3.9 or later and the project dependencies installed, run
this command from the repository root. No server, native build, credentials or cloud
account are needed.

```bash
PYTHONPATH=src python3 -m bench.harness.restore_drill
```

The command accepts no data paths. It clears inherited `TRAILGREP_*` settings in
its own process, uses the Python chunk codec and creates a fresh temporary directory.
It removes that directory on exit. A successful run exits zero and prints one JSON
object with `ok` set to `true`. Any failed check stops the rehearsal with a nonzero
exit code. Save the output and the Git revision when recording a rehearsal.

| Check | Expected evidence |
|---|---|
| A real partition writer saves a copy after 32 events and stops again at 96. It finishes one source file and checkpoints partway through the next. | `snapshot_events` is 96 |
| All handles are closed. The backup, verify and restore functions used by the CLI copy a SQLite database containing a saved query. The drill separately copies the entire chunk index, receipts and writer state into clean directories and checks every file against a SHA-256 inventory. | `databases` is 1 and `index_files` is positive |
| Three disposable copies have a changed database byte, a changed segment byte of the same length, or a missing checkpoint. | `damaged_copies_rejected` lists `metadata`, `segment` and `checkpoint`. The CLI's backup code rejects damaged metadata. The drill's independent inventory check rejects index damage. |
| Seven copies lose some or all of their job progress or mix the 32-event and 96-event snapshots. | `progress_copies_rejected` lists all seven. The writer returns `StaleJob` with no writes and the drill rechecks every existing event ID. |
| A copy omits the lease but keeps the complete index and job. | The next three writer runs ingest 32, 15 and zero events, with all 143 original events present exactly once. |
| A new engine opens the restored index. Each event's source fields and internal ID match. The restored saved query returns the exact counts by event name and a filtered query counts only GetUser events. | All 96 original events are present with no partial, approximate or timed-out results. |
| One more source file arrives. A fresh writer resumes from the copied checkpoint. The drill checks each event and repeats both queries. | `resumed_events` is 58, comprising 47 pending events and 11 new ones. `verified_events` is 154. |
| Another restart reads no completed objects. The original stopped index and pristine snapshot still match their inventories. | `replayed_on_restart` is 0 |

To rehearse with your own **isolated test deployment**, stop collectors, servers,
writers, readers and maintenance jobs before taking a coordinated copy. Preserve
the index root, including hidden files and the entire `_ingest/` tree, and any
separate checkpoint store at the same point in time. Record the source URI, job,
partition count, rule, index prefix and exact query answers. Keep the immutable
inputs available under their original identities. Retain the checksums in separate
trusted storage. Restore into empty, isolated destinations and compare inventories
before starting any process. Recheck event identities and queries before allowing
writers to resume, then compare new and old IDs again after a second restart.

For partition writers on receipt-enabled chunk indexes, preserve the
`ingested.*` objects **inside the index** as well. Each links one part to the
last segment it checkpointed, even if you keep `--state` in a different store.
The provisional record written before a receipt and the settled record written
afterward can name the same segment. Keep the recorded phase intact. A settled
job cannot resume from a provisional index snapshot. When an established part
loses its progress, or its saved publication disagrees with the index, the writer
stops with `StaleJob`. Restore both stores from the
same verified snapshot. Using `--forget` to bypass this check can duplicate all
the events already present in the index.

A stopped copy with intact progress can resume even if the lease object was
omitted. Leave live leases alone. Restart all writers on the same release.
Since 30 December 2026 a job is of version 3, and an earlier release refuses a
job that this release has opened. A snapshot that predates these records gains
protection the first time a writer of this release starts on it: for each part
with ingested files the writer saves a record in the index, and then a
checkpoint that names it, before it ingests anything more. It does that also
when nothing is left to ingest. If both the index-side record and all progress
are absent, nothing in the job tells a damaged restore from a new job. That is
the case for a job of an earlier release whose progress is lost before a writer
of this release has started on it once, for a job on an index without receipts
and for a job on another engine. A writer therefore asks the index before it
reads the first file of a part it has nothing written down about, and stops with
`StaleJob` when the index already holds events of the part's files. After the
whole folder of a job of an earlier release was lost, start the nodes once with
`TRAILGREP_INGEST_CHECK_INDEX=2`: nothing is left that says the job is an older
one, and the default asks only where it can see that.
[Several machines](several-machines.md) has the message and the ways on. The
question does not see a part whose progress was put back from an older copy and
still names some of its files. Keep the independent inventory and verify it
before starting writers.

One refusal is not a damaged restore. A writer of an earlier release that was
still running while the job was upgraded can write to a part afterwards. Writers
of this release then stop at that part with `StaleJob`, and nothing was lost.
[Several machines](several-machines.md) has the way out by hand: with every
writer stopped, remove the witnesses of that part (`*.checkpoint.*` next to its
state) and its `ingested.*` records inside the index, both. Use it only when you
know that the progress and the index are current. After a restore, restore both
stores from the same verified snapshot instead.

This rehearsal covers a consistent local snapshot of the partition writer and the
built-in chunk engine. It does not exercise a live copy, an older database against a
newer index, restoration of a remote bucket, or recovery of a lost secret key.
`trailgrep restore --check` alone only verifies the database archive.

## What was rehearsed

On 24 December 2026, the two commands were exercised by the project's tests on scratch
folders: a backup of a database that was open and being written, a restore into an
empty folder and into a folder in use, a server started on the restored folder that
still knew its users and roles, and each refusal named above (a newer schema, a wrong
checksum, a file that is not a backup, a folder that is not empty, another index
prefix). Neither command was run against a production data directory.

Before the commands existed, a restore was rehearsed by hand, in the server code with
the in-memory test engine:

1. A server with three rules, three alerts and one index rule that had ingested one
   file of five events.
2. Online backups of the three databases with `sqlite3`, each passing
   `PRAGMA integrity_check`.
3. A second server started on the copies, with the same secret key and an **empty**
   engine. It showed the user, the three rules and the three alerts, and
   `schema_version` 7.
4. A backfill on the existing index rule: 0 objects.
5. A new index rule with the same settings and a backfill: 1 object, 5 events,
   searchable.

Not rehearsed: a restore on Docker, AWS or Kubernetes; a restore with a real Quickwit
node; a restore of a database written by another version; restoring the index bucket
itself; and the case where files were ingested after the backup was made. What this
page says about that case follows from how ingested files are recorded.

## Limits

- The server does not run backups by itself. Schedule `trailgrep backup` with your own
  scheduler, or with the systemd timer in `deploy/systemd`.
- The backup holds the SQLite databases only. Lookup table files, collected objects and
  the index are not in it, and neither is the secret key.
- The syslog lines that are kept on disk over a stop (`intake-spool/` in the data
  directory, see [Syslog](../ingestion/forwarders/syslog.md)) are
  not in a backup. The command counts their files with the other files it did not
  take. A restore does not touch the folder, also with `--force`: the lines that are
  in the data directory are stored after the next start, for the receiver they were
  taken in for when the restored state still has it, and dropped and logged when it
  does not. A restore into an empty folder, such as on a new machine, has no kept
  lines; the ones on the old disk are lost with it.
- A database behind a link is copied through the link. What else is in a linked folder
  is counted with the other files, and a linked folder that is very large is walked
  in full.
- A damaged database is known by its name, or by what is left of its header. A file
  whose name does not end as a database file's does, and whose header is destroyed
  beyond its first sixteen bytes, cannot be told from any other file: it is counted
  with the other files the command says it did not take. A backup that would replace
  one that holds it is still refused.
- A backup that is killed part way leaves a hidden folder beside the backup file, with
  the copies it had made, readable by its owner only. The earlier backup is untouched.
  The next backup into that folder removes it once nothing was put into it for a day
  (`TRAILGREP_BACKUP_LEFTOVER_SECONDS`, from 60 seconds to 30 days).
- Each database is consistent in itself. Two databases are copied one after the other,
  not at the same instant.
- A restore over a store that an older release restored from an older backup, and that
  was used more since than the workspace of the newer backup, cannot tell that store
  from a later state of the workspace, and takes away what it lacks. The command lists
  every removal, the store it replaced is kept in `replaced-<time>`, and
  `--credentials-as-of-backup` brings everything back.
- A backup is not encrypted. It holds password hashes, hashes of API keys and encrypted
  secrets. `detect.db` in it holds sample events of streaming rules, up to five for each
  rule, group value and minute, and the group values of checks of past data. Store it
  where only operators can read it.
- `trailgrep restore --force` does not check that the server is stopped.
- The index prefix is compared with the environment of the command, not of the server.
  Run the restore with the environment the server will start with.
- `--force` lifts both refusals at once: a data directory that is not empty and
  another index prefix. There is no flag for only one of them.
- There is no point-in-time recovery for the databases beyond the copies you make.
- The index is not backed up by Trailgrep. With the index in a bucket, turn on versioning
  or replication on that bucket if rebuilding from raw logs would take too long. A copy
  of an index of the built-in engine has to hold every object under the index, the
  `commit.` object and the `added.` objects included: an index without its commit
  record, or without a segment that record or a receipt names, is not searched until
  you put the object back or run `trailgrep engine repair`. Without the record the
  command stops unless you pass `--without-record`. A segment that was copied without
  its `added.` object, before a commit record named it, is not part of the copy's
  index: `trailgrep engine repair` counts it and `--unacknowledged adopt` takes it in.
  In a bucket a deleted index leaves an `index.json` of 25 bytes behind, which is no
  index; copy it or leave it out. See [The chunk engine](chunk-engine.md).
- There is no tool that removes the duplicate events a restore can cause.
- Health history and the result cache are in memory and are not part of any backup.
