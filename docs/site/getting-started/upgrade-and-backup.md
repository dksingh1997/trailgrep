---
title: Upgrade and back up
description: Know which files hold Trailgrep's state, back them up on each install path, restore them, and move to a new version with a way back.
order: 60
---

# Upgrade and back up

Trailgrep keeps its state in a small number of places. This page says what they are, how
to copy them on each install path, how to restore, and how to upgrade with a way back.
Read it before you put logs you care about into an install.

> **Note** Status on 24 December 2026. The procedures on this page were not rehearsed
> end to end on a running install, and no upgrade between two released versions exists
> yet. Two things were run. The SQLite online backup shown below was run against a
> scratch database. A restore with a lost index was rehearsed in the server code with an
> in-memory engine and one file of five events; "Restore" says what it showed. The
> Docker, AWS and Helm commands were validated structurally and not applied. Rehearse a
> restore on your own install before you rely on it.

## What holds state

| What | Where | If you lose it |
|---|---|---|
| Metadata database `trailgrep.db` | The data directory (`TRAILGREP_DATA_DIR`) | Users, roles, API keys, rules, alerts, cases, sinks, dashboards and settings are gone |
| `connections.db` | The data directory | The record of which files were ingested, the cursors of the API collectors and the progress of backfills are gone. Trailgrep no longer knows what it ingested |
| `detect.db` | The data directory | The time each rule last ran, rule versions, severity overrides, maintenance windows, what first-seen rules remember and the stored counts of streaming rules are gone. Rules still run: a streaming rule starts with empty counts, and no rule evaluates the windows it missed |
| `reports.db` | The data directory | The log of report runs is gone |
| `TRAILGREP_SECRET_KEY` | Wherever you keep secrets | Secrets stored in `trailgrep.db` cannot be read: sink secrets, connection credentials, authenticator secrets. Everything else still works |
| The index | With Trailgrep's built-in engine (`chunk`), the default: the folder `chunks` in the data directory, or the bucket you named. With Quickwit, which the deployment files run: a local folder, or `indexes/` in the index bucket | Search has no data until you ingest again from the raw logs |
| Objects Trailgrep writes itself | `TRAILGREP_OBJSTORE_URL`: a local folder, or `collect/` in the index bucket | Events pulled from vendor APIs that were not indexed yet |
| Quickwit's write-ahead log, where Quickwit is the engine | Quickwit's local data directory | Events accepted in the last seconds and not yet written to the index |
| Your raw logs | Your own log buckets | Not Trailgrep's to lose: Trailgrep only reads them |

Three of these matter most. `trailgrep.db` is small and holds everything you configured.
`connections.db` is what stops a file from being ingested twice. The raw logs are what
makes the index rebuildable. Back up the first two together, from the same moment, and
keep the third.

## Back up

### The databases

`trailgrep backup` copies every database of the data directory into one file, with SQLite's
online backup, so the server may keep running:

```bash
trailgrep backup trailgrep-backup.tar.gz
```

```text
Backup written to trailgrep-backup.tar.gz (13.9 KB).
  connections.db                  57.3 KB  sha256 7d052c74ed41c614
  detect.db                       53.2 KB  sha256 2a6b352b3925bc87
  trailgrep.db                      606.2 KB  sha256 242f656c51143856
  reports.db                      36.9 KB  sha256 9d0fb87308e62158
Store schema version 5, Trailgrep 0.1.0.
Not in the backup: the secret key. Without TRAILGREP_SECRET_KEY the saved credentials in this backup cannot be read.
```

That command was run on a small test data directory that held one rule; the path is
shortened here. The backup does not hold the secret key, the lookup table files or the
index. `trailgrep restore --check trailgrep-backup.tar.gz` verifies a backup file against its
checksums and writes nothing.

`detect.db` also holds the per-minute counts of streaming rules, with up to five sample
events for each rule, group value and minute. On a server with many streaming rules the
file is much larger than the one shown here, and the backup contains those events.

Without the `trailgrep` command on the machine, SQLite's own tool does the same for one
file at a time. Run this with the `sqlite3` command-line tool on the machine that holds
the data directory:

```bash
sqlite3 trailgrep-data/trailgrep.db ".backup 'trailgrep-backup.db'"
```

That command was run. Do the same for the other files; this loop was not run:

```bash
mkdir -p backup
for name in trailgrep connections detect reports; do
  sqlite3 "trailgrep-data/$name.db" ".backup 'backup/$name.db'"
done
```

A file that does not exist yet is created empty by `sqlite3`; `reports.db` appears with
the first report run. Copying the files with `cp` while the server runs can produce a
damaged copy. Either use the commands above, or stop the server first.

Store the copy somewhere else, and store `TRAILGREP_SECRET_KEY` separately from it. The
copy contains hashes of API keys and encrypted sink secrets. Whoever has both the copy
and the secret key can read the sink secrets. The sample events in `detect.db` are not
encrypted: whoever has the copy can read them.

### Laptop and plain Linux host

Stop the server, and the Quickwit node if you run one, then copy the whole data
directory:

```bash
tar -czf trailgrep-data-backup.tgz -C trailgrep-data .
```

That includes the index: under `chunks/` with the built-in engine, under `engine/` with
a Quickwit node that `deploy/local/install.sh` set up. For a large index, back up the
`.db` files often and the index rarely, or not at all if you keep the raw logs.

### Docker

The Compose project is named `trailgrep`, so the two volumes are `trailgrep_trailgrep-data` and
`trailgrep_quickwit-data`. Stop the services, then copy each volume to a file in the
current folder:

```bash
cd deploy/docker
docker compose stop

docker run --rm -v trailgrep_trailgrep-data:/data:ro -v "$PWD":/backup \
  python:3.12-slim-bookworm tar -czf /backup/trailgrep-data.tgz -C /data .

docker run --rm -v trailgrep_quickwit-data:/data:ro -v "$PWD":/backup \
  python:3.12-slim-bookworm tar -czf /backup/quickwit-data.tgz -C /data .

docker compose start
```

Keep a copy of `.env` too. It holds the two secrets.

### AWS

| State | On ECS Fargate | On EC2 |
|---|---|---|
| The `.db` files | On the EFS file system the stack created. Back it up with AWS Backup, on a daily plan | On the separate EBS data volume. Take snapshots of the volume |
| Index and collect buffers | In the index bucket | In the index bucket |
| The two secrets | In Secrets Manager | In Secrets Manager |

To snapshot the EC2 data volume, with the `ec2_data_volume_id` output of the Terraform
module:

```bash
aws ec2 create-snapshot --volume-id vol-0123456789abcdef0 \
  --description "trailgrep data volume"
```

The index bucket has versioning off, on purpose: the engine merges and deletes index
files all the time, and versioning would keep and bill every deleted file. The
consequence is that a deleted index file is gone. The protection is in three places:

- The templates give write access to the bucket to the service role only. Do not
  grant it to other roles or users.
- The CloudFormation stack retains the bucket when the stack is deleted, and Terraform
  refuses to destroy a bucket that is not empty unless you set
  `index_bucket_force_destroy`.
- The raw logs stay in your log buckets, so an index can be built again.

If you need a second copy of the index for compliance, copy the bucket on a schedule
with a tool of your choice while ingest is quiet. This was not tried.

### Kubernetes

The chart keeps the data directory on a PersistentVolumeClaim and marks the claim so that
`helm uninstall` leaves it in place. Back up the volume with the snapshot feature of
your storage class.

## Restore

1. Stop the server.
2. Put the databases back, all from the same backup. With a file that `trailgrep backup`
   wrote, run `trailgrep restore trailgrep-backup.tar.gz`. It checks the file first, refuses a
   backup from a newer Trailgrep, and refuses a data directory that is not empty unless you
   pass `--force`, which keeps what it replaces in a `replaced-<time>` folder. With
   copies of the `.db` files, put them into the data directory yourself and remove
   leftover `-wal` and `-shm` files of the old state. On Docker, unpack the archive
   into the volume the same way it was packed.
3. Start the server with the **same** `TRAILGREP_SECRET_KEY` as when the backup was made.
4. Run the checks in [Validate your install](validate.md).

`trailgrep restore` was run once, into an empty folder, from the backup shown above. It
answered `Restored 4 databases` and the rule was listed afterward.

What to expect afterward: alerts, cases and edits made after the backup are gone. Files
that were ingested after the backup are ingested again, because the restored
`connections.db` does not know them, so the index holds those events twice. The stored
counts of streaming rules are used only when the backup was written at most 30 minutes
before the server starts. From an older backup they are discarded and each streaming
rule starts empty.

### The index was lost and the databases survived

`connections.db` remembers which files were already ingested, so that the same file is
not indexed twice. It does not know that the index is gone. This case was rehearsed: a
backfill on the existing index rule, against an empty index, read **0 objects**, and the
index stayed empty.

For you this means that creating the index again and starting a backfill is not enough.
Trailgrep reports a finished backfill and you have no data. To rebuild the index:

1. Note the settings of each index rule: `GET /v1/index-rules/{id}`.
2. Delete the index rule.
3. Create it again with the same settings. A new rule starts with no record of
   ingested files.
4. Start a backfill for the new rule with `POST /v1/backfills`, as in
   [Connect your first source](first-source.md).

In the rehearsal, the backfill of the new rule ingested the file again and a count over
the index returned all five events. Do step 2 before step 3: two index rules that read
the same files into the same index each ingest every new file.

After a rebuild, compare the event count of the index with what you expect. A rebuild
is metered as ingest, like any backfill, and only as much history comes back as your
raw logs still hold. [Backup and restore](../operations/backup-and-restore.md) has the
full procedure and what else to expect.

### The databases were lost and the index survived

The events are still searchable once you start a fresh server against the same engine
data, but users, rules, alerts and sinks must be created again. A new connection to the
same bucket has no record of ingested files. Before you enable it, decide where it
starts, or it ingests every file again and the index holds each event twice.

## Upgrade

### Before every upgrade

1. Read the release notes of the new version.
2. Back up the `.db` files in the data directory.
3. Note the version you run now, so that you can go back:

```bash
trailgrep version
```

The built-in engine is part of Trailgrep, so it has no version of its own to pin. Where
Quickwit is the engine: Trailgrep is built and tested with Quickwit 0.9.3, and every
deployment file that runs it pins that version. Do not change the Quickwit version on
its own. A Trailgrep release that moves to a newer one will say so.

### Laptop and plain Linux host

Update the checkout, install it into the same virtual environment, and restart:

```bash
. .venv/bin/activate
pip install -e .
trailgrep version
```

The `-e` option keeps Trailgrep running from the checkout, where the server finds the web
app. Running the command again picks up any dependency the new version added.

Then stop `trailgrep serve` and start it again. If you run Quickwit and a release changes
the pinned Quickwit version, run `./deploy/local/install.sh` again. It installs the new
Quickwit release beside the old one and rewrites the launcher.

### Docker

```bash
cd deploy/docker
docker compose build --pull
docker compose up -d
docker compose ps
```

`up -d` replaces only the containers whose image or settings changed. The volumes are
kept.

### ECS Fargate

Push the new image with a new tag. Then change the image parameter and deploy again:
`TrailgrepImage` in CloudFormation, `trailgrep_image` in Terraform. The service stops the old
task before it starts the new one, because two tasks must never write the same
database. Expect an outage of a minute or two.

Use a new tag for every build. If you push a new image under the same tag, ECS does not
notice the change.

### EC2

Change `trailgrep_image` and apply. The module replaces the instance when its start-up
script changes. The data volume is separate from the instance: it is detached from the
old instance and attached to the new one, and the script formats it only when it is
blank.

### Kubernetes

```bash
helm upgrade trailgrep deploy/helm/trailgrep --namespace trailgrep --reuse-values \
  --set image.tag=0.1.1
```

The Deployment uses the `Recreate` strategy for the same reason as ECS.

### After every upgrade

Run the four checks in [Validate your install](validate.md).

## Go back

Deploy the previous image tag, or check out the previous version and install it. If the
new version changed a database, restore the copies of the `.db` files you made before
the upgrade. The project does not yet state whether an older version can open a database
that a newer version has written, which is why the backup comes first.

## Changing the secret key

Do not replace `TRAILGREP_SECRET_KEY` with a new value and restart. Stored secrets are
encrypted with it, and with a different key they cannot be read.

To rotate the key, keep the old one available while the stored values are rewritten:
start the server with the new key in `TRAILGREP_SECRET_KEY` and the previous one in the
second variable that [Secrets](../admin/secrets.md) names, then rewrite the stored
secrets. The steps are in that page, under "Rotate the encryption key". Back up
`trailgrep.db` first. The rotation was not rehearsed on a running install.
