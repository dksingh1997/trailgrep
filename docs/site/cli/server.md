---
title: Run and check the server
description: Start Trailgrep with trailgrep serve, find what is missing with trailgrep doctor, load demo data, read the status and the settings, keep the configuration in git with trailgrep config export, diff and apply, and back up and restore the data directory.
order: 20
---

# Run and check the server

These commands start Trailgrep and tell you whether it is healthy. Use `doctor` before the
first start and whenever something stops working, `demo` to get data to look at, and
`status` and `config show` to see what a running installation is doing.
`config export`, `config diff` and `config apply` keep the configuration of a server in
a file under version control.

```bash
trailgrep doctor
```

```text
ok    python            3.9.6
ok    pyyaml            6.0.2
ok    data directory    /srv/trailgrep/data does not exist yet and can be created
ok    secret key        TRAILGREP_SECRET_KEY is set
ok    settings          the TRAILGREP_* settings are valid
ok    index prefix      trailgrep- (the default)
ok    engine            /srv/trailgrep/data/chunks can be read and written
ok    object storage    file:///srv/trailgrep/data/objects can be listed (it is empty)
ok    storage accounts  none is stored yet
9 checks: 9 passed, 0 failed.
```

> **Note** The outputs of `doctor`, `status`, `config show`, `engine` and `node` on this
> page come from runs on the built-in engine in a scratch folder. The others come from
> test runs where a stand-in answers for the search engine. Paths were shortened to
> `/srv/trailgrep`.

## trailgrep doctor

`doctor` checks what Trailgrep needs, prints one line per check, and gives the fix next to
each failure.

| Check | Passes when |
|---|---|
| `python` | Python is 3.9 or later |
| `pyyaml` | PyYAML can be imported |
| `data directory` | The data directory exists and is writable, or can be created |
| `secret key` | `TRAILGREP_SECRET_KEY` is set, and it reads the secrets that are stored. Stored credentials are encrypted with it. The check fails when stored secrets are under another key: the state after a restore with the wrong key |
| `settings` | Every `TRAILGREP_*` setting has a usable value |
| `index prefix` | `TRAILGREP_ENGINE_INDEX_PREFIX` is not set, or has a usable value. The line shows the prefix |
| `engine` | The built-in engine can make, read and write its folder, or list its bucket. Quickwit answers at the engine URL |
| `object storage` | The object store of the installation can be listed |
| `storage accounts` | Each stored storage account can be listed, one line per account |

When a check fails, the command exits with status 3 and names the failed checks on
standard error. Here no secret key is set, and the engine is a Quickwit node at an
address where nothing listens:

```bash
trailgrep --engine quickwit --engine-url http://127.0.0.1:7281 doctor
```

```text
ok    python            3.9.6
ok    pyyaml            6.0.2
ok    data directory    /srv/trailgrep/data is writable
FAIL  secret key        TRAILGREP_SECRET_KEY is not set  Fix: Set TRAILGREP_SECRET_KEY to a long random value and keep it: stored credentials are encrypted with it. One way to make one: python3 -c 'import secrets; print(secrets.token_hex(32))'
ok    settings          the TRAILGREP_* settings are valid
ok    index prefix      trailgrep- (the default)
FAIL  engine            no answer from http://127.0.0.1:7281  Fix: Start the Quickwit node, or point at it with --engine-url or TRAILGREP_ENGINE_URL. The deploy folder has a compose file that starts one. The engine is chosen with --engine or TRAILGREP_ENGINE.
ok    object storage    file:///srv/trailgrep/data/objects can be listed (it is empty)
ok    storage accounts  none is stored yet
9 checks: 7 passed, 2 failed.
```

```text
trailgrep: 2 checks failed: secret key, engine. The lines above say how to fix them.
```

The built-in engine has no node to start. Its check fails when its folder cannot be
made or written, here with `--engine-url /dev/null/chunks`:

```text
FAIL  engine            /dev/null/chunks cannot be read and written  Fix: Check that the folder or bucket the engine keeps its indexes in can be read and written by this user, or name another with --engine-url or TRAILGREP_ENGINE_URL. The engine is chosen with --engine or TRAILGREP_ENGINE.
```

`doctor` makes nothing: a folder it had to make to find out whether it can be written
is taken away again.

`doctor` waits for the engine no longer than the health checks do, 5 seconds unless
the engine bound of [Health](../operations/health.md) is set. An engine that takes the
connection and never answers fails the `engine` line with `no answer from` its address
and `its health check has not answered for 5 seconds`. `engine show` and `engine move`
wait no longer either, and say that the engine does not answer.

When the settings are not usable, the checks that depend on them are skipped, so fix the
`settings` line first. `--json` prints `{"ok": ..., "checks": [...]}` where each check has
`name`, `ok`, `detail` and `fix`.

One more line, `services`, is printed only when it fails: a service did not start (a
database of the data directory such as `connections.db` or `reports.db` cannot be
opened), or runs without something it needs (the detect service without `detect.db`).
The line names each service with the reason. Both it and the stored-secrets part of
`secret key` need the databases, so they are checked once `trailgrep.db` exists.

With `--api-url`, `doctor` checks a running server instead: that it answers, that its
engine is reachable, that its secret key is set and reads the stored secrets, that its
services run, and its storage accounts.

### The index prefix

Every index of a deployment is `<prefix><name>` in the search engine, so that several
deployments can share one engine. The prefix is `trailgrep-` unless
`TRAILGREP_ENGINE_INDEX_PREFIX` is set in the environment. The server and every command
must run with the same value: with another prefix a command sees none of the indexes.
`doctor` prints the prefix, and `status` prints it when it is not the default.

A malformed value is refused. `doctor` reports it and skips the checks that need the
engine:

```text
FAIL  index prefix    TRAILGREP_ENGINE_INDEX_PREFIX is 'Acme_Prod'. It must be 2 to 32 characters, start with a lowercase letter, hold only lowercase letters, digits and hyphens, and end with a hyphen, for example acme-prod-.  Fix: Correct TRAILGREP_ENGINE_INDEX_PREFIX, or unset it to use the default. The server and every command must run with the same value.
```

Every other command that needs the engine stops with status 2 and the same message as
its one line on standard error, before it opens the data directory:

```bash
trailgrep index list
```

```text
trailgrep: TRAILGREP_ENGINE_INDEX_PREFIX is 'Acme_Prod'. It must be 2 to 32 characters, start with a lowercase letter, hold only lowercase letters, digits and hyphens, and end with a hyphen, for example acme-prod-.
```

Commands that do not use the engine, such as `trailgrep version`, `trailgrep config show` and
`trailgrep rules validate`, still run. So does a command with `--api-url`: there the server
talks to the engine, and the variable of your machine is not used.
[Several deployments on one engine](../operations/running-more-than-one.md#several-deployments-on-one-engine)
explains when to set a prefix.

> **Note** The engine check was run on the built-in engine in a folder and against an
> address where no Quickwit node listens. The object storage checks are tested with
> stand-ins. They were not run against S3, Google Cloud Storage or Azure Blob Storage.

## trailgrep serve

`serve` runs the API, the web app, the ingest workers and the detection scheduler in one
process. Stop it with Ctrl-C.

```bash
trailgrep serve --listen 127.0.0.1:8280
```

When the server is ready it prints the address of the web app and of the API, the engine
it uses and its data directory. On a first run it also prints how to create the first
administrator.

| Option | Meaning |
|---|---|
| `--listen HOST:PORT` | The address to bind. Default `127.0.0.1:8280`, or `TRAILGREP_LISTEN` |
| `--no-workers` | Serve the API and the web app only: no ingest workers, no detection scheduler, no housekeeping |

`serve` checks the settings before it starts and refuses bad ones with status 2:

```bash
trailgrep serve --listen nonsense
```

```text
trailgrep: The settings cannot be used: listen (command line) is not usable ('nonsense'): use host:port, for example 127.0.0.1:8280
```

If the server cannot start or cannot bind its address, the reason is the one line on
standard error and the status is 1.

> **Note** `trailgrep serve` was not started for this page: the environment the page was
> written in cannot open a listening port. The checks of the settings and the hand-off to
> the server are tested with a stand-in for the server.

## trailgrep demo

`demo` generates sample logs of a made-up company, ingests them, installs rule packs,
and creates connections, alerts and cases, so that every screen has something to show.

```bash
trailgrep demo --size 2MB
```

```text
The demo data is loaded.
events         2624
days           14
indexes        4
connections    10
rule packs     11
rules          698
alerts         95
cases          2
stories        5
saved queries  7
users          6
Start the server with `trailgrep serve --data-dir /srv/trailgrep/data`, open http://127.0.0.1:8280, and create the first administrator there.
```

The last line says what to do next, and it depends on whether a person can sign in. The
users of the demo have no password, so on a new data directory nobody can:

| The data directory | The last line |
|---|---|
| Nobody can sign in, and no admin API key is set | Start the server, open the address, and create the first administrator there |
| Nobody can sign in, and `TRAILGREP_ADMIN_API_KEY` is set | The same, and it adds that the setup page will ask for your admin API key |
| Someone can sign in | Start the server, then open the address |

The key itself is never printed. To create the first administrator from the terminal
instead, see [the first administrator](admin.md#the-first-administrator).

| Option | Meaning |
|---|---|
| `--size SIZE` | About how much raw log data to generate, for example `50MB` or `1GB`. Default `200MB`. One event counts as 1 kB, so `200MB` is about 200,000 events |
| `--remove` | Take the demo data out again |

Loading the demo twice changes nothing the second time. `trailgrep demo --remove` deletes
what the demo created and leaves everything else. It prints one sentence about what
went and a second about what stays behind:

```bash
trailgrep demo --remove
```

```text
Demo data removed: 95 alerts, 2 cases, 10 connections, 10 dashboards, 290 detections, 3 entities, 1497 files, 10 index rules, 4 indexes, 11 rule packs, 698 rules, 7 saved queries, 1 sink, 1 storage account, 6 users. Its documents in the built-in indexes _detections, _usage, _audit stay until the retention of each index removes them: built-in indexes take no deletions.
```

What stays are the demo's documents in the built-in indexes, and an index that existed
before the demo was loaded, which keeps the demo's events. `--json` prints the counts
as `removed`, each thing that stays with the reason as `left`, and the sentence as
`line`. Without a demo the command prints `Removed the demo data: there was none.`

With `--api-url`, the server loads the demo and the command waits for it, asking every
two seconds. Through a server `--size` must be from `2MB` to `2GB`.

> **Note** The run above used the stand-in engine and took about ten seconds. The default
> size was not timed, and the demo was not loaded into a real Quickwit node.

## trailgrep status

`status` prints one screen about the installation and exits with status 1 when the
overall state is not `ok`.

```bash
trailgrep status
```

```text
status      ok
version     0.1.0
where       data directory /srv/trailgrep/data
engine      ok at /srv/trailgrep/data/chunks, 1 indexes
sources     0 in all: 0 healthy, 0 delayed, 0 quiet, 0 failing, 0 paused
rules       0 active, 0 staging, 0 paused, 0 with errors
sinks       0 in all, 0 failing
secret key  set
scheduler   not running
watchdog    not meant to run in this process
process     this command, which is not a server and runs no background work. No process holds the worker lease: nothing collects data or runs detections until a server starts.
```

`scheduler` says `not running` when the command reads a data directory, because the
scheduler lives in the server process. Ask the server itself with `--api-url` to see
whether its scheduler runs. `--json` prints the full status object of `GET /v1/status`.

`watchdog` is the platform watchdog of the health service. It is `running`, or `not
running; the server keeps trying to start it` with the number of starts the system
refused, or `not meant to run in this process` for this command and for a standby.
Each service that did not start, and each that runs without something it needs, has a
`service` row with the reason:

```text
service     connections did not start: DatabaseError: file is not a database
service     detect impaired: its state file detect.db could not be opened
```

A server that does not report these prints neither row.

The first row is `ok` only when nothing is known to be wrong. It is `down` when the
engine does not answer, and `degraded` when a service did not start or runs without
something it needs, when stored secrets cannot be read with the secret key that is
set, when a route module was skipped or when a background job failed. The command then
exits with status 1 and says why on standard error, one reason for each fault:

```text
trailgrep: The status is degraded. services.connections: The connections service is not running: it did not start (DatabaseError: file is not a database). What it does is not done until the cause is removed and the server is restarted.
```

The `process` row says what the process that answered does, and which process holds the
worker lease of the data directory. The holder is the one process that collects data and
runs the detections. On a data directory the process that answers is the command itself,
so the row tells you whether a server is at work there. Through `--api-url` it is the
server you asked:

```bash
trailgrep status --api-url https://trailgrep.example.com
```

```text
process     standby: it serves requests and takes over the background work when the holder of the worker lease stops. The worker lease is held by host trailgrep-1.example.com, pid 4242.
```

| Role | What the process does |
|---|---|
| `primary` | Serves requests and runs the background work. It holds the worker lease |
| `standby` | Serves requests. It takes the lease when the holder stops renewing it |
| `api` | Serves requests and never runs the background work (`TRAILGREP_ROLE=api`) |
| `worker` | Runs the background work. Its API is closed (`TRAILGREP_ROLE=worker`) |

When no process holds the lease, the row says that nothing collects data or runs
detections until a server starts. When the holder has stopped renewing the lease, the
row says how long ago it last did and after how long another process may take it.
[Running more than one process](../operations/running-more-than-one.md) explains the
lease and the roles.

When `TRAILGREP_ENGINE_INDEX_PREFIX` is set, a row after `engine` shows it:

```text
index prefix  acme-prod- (TRAILGREP_ENGINE_INDEX_PREFIX): every index of this deployment is acme-prod-<name> in the engine
```

On a data directory this is the prefix of the command's own environment. Through
`--api-url` the command shows the prefix that the server reports in its status. This
version of the server does not report it, so the row is missing there.

> **Note** The `standby` line above is from a test where a scripted server answers. The
> roles were not observed with two running servers from the command line.

## trailgrep config show

`config show` prints every setting with its effective value and where the value comes
from. Secrets are never printed: a set secret shows as `(set, hidden)`, and credentials
inside a URL are replaced with `***`.

```bash
trailgrep config show
```

```text
SETTING               VALUE                               FROM
data_dir              /srv/trailgrep/data                    --data-dir
engine                chunk                               default
engine_url            /srv/trailgrep/data/chunks             default
listen                127.0.0.1:8280                      default
public_url            http://127.0.0.1:8280               default
objstore_url          s3://***@logs-bucket/trailgrep         TRAILGREP_OBJSTORE_URL
web_dir               /opt/trailgrep/web                     default
workspace_name        Trailgrep                              default
max_body_bytes        33554432                            default
request_timeout       30                                  default
query_max_scan        200000                              default
query_max_limit       10000                               default
scheduler             yes                                 default
rate_limit            api=1200,anonymous=120,ingest=6000  default
log_format            text                                default
secret_key            (set, hidden)                       TRAILGREP_SECRET_KEY
admin_api_key         -                                   not set
api_url               -                                   not set
api_key               -                                   not set
```

The output above is shortened: the command prints every setting, more than forty of
them. [Configuration](../operations/configuration.md) explains each one.

A setting with a value that cannot be used stops the command with status 2 and names the
setting:

```text
trailgrep: The settings cannot be used: request_timeout (TRAILGREP_REQUEST_TIMEOUT) must be a whole number, not 'soon'
```

## Configuration as code

`config export`, `config diff` and `config apply` keep everything that is configuration,
and not data, in one YAML file. You review a change to the file like a change to code,
and a CI job applies it.

People ask whether Trailgrep has a Terraform provider. It does not, and these three
commands are the answer: one declarative file, a plan before anything changes, an apply
that changes nothing the second time, and a check that fails a CI job when the server
has drifted from the file. There is no state file to store, because objects are matched
by name.

```bash
trailgrep config export --out trailgrep.yaml
```

```text
Wrote 6 objects of 13 kinds to trailgrep.yaml.
```

```text
note: 1 secret is not in the file. `trailgrep config apply` on another server needs: SINKS_SOC_WEBHOOK_CONFIG_HMAC_SECRET.
```

The file starts like this:

```yaml
version: 1
roles: []
indexes:
- name: cloudtrail
  description: AWS CloudTrail of every account
  profile: lean
  retention_days: 90
lookups: []
sinks:
- name: soc-webhook
  config:
    hmac_secret:
      secret_ref: SINKS_SOC_WEBHOOK_CONFIG_HMAC_SECRET
    url: https://hooks.example.com/soc
  enabled: true
  min_severity: high
  type: webhook
reports:
- name: Weekly sign-in review
  delivery:
    sink_id:
      ref: sinks/soc-webhook
    type: sink
  schedule: weekly monday 08:00
  timezone: UTC
```

### What is in the document

| Kind | What it holds |
|---|---|
| `roles` | The roles you created. The built-in roles are left out |
| `indexes` | Index settings: profile, retention and description. Never the events |
| `lookups` | Lookup table definitions: columns, key and description. Never the rows |
| `sinks` | Alert destinations, with their routing: severity, tags and rules |
| `storage_accounts` | The cloud accounts that connections read from |
| `connections` | Connections, with the index rules and collect rules that belong to them, whether the text of rejected records is kept (`keep_rejects`) and whether the connection is paused (`state`: `active` or `paused`). Both are always written, so `config diff` reports a connection that was paused, resumed or switched at the server. `apply` creates a paused connection paused: it never collects on the new server |
| `index_rules`, `collect_rules` | The rules that do not belong to a connection |
| `saved_queries` | Saved queries |
| `dashboards` | Dashboards with their panels and variables |
| `playbooks` | Response playbooks |
| `reports` | Report schedules. An installed compliance pack is a report, so it is here |
| `settings` | Workspace settings, among them the ingest budget |

Three rules make the file safe to commit and safe to apply to another server:

- **No secret is written.** A stored secret becomes `{secret_ref: NAME}`. A secret that
  is already a reference (`env:NAME` or `file:/path`) is written as that reference.
- **No id is written.** Where one object points to another, the file says
  `{ref: sinks/soc-webhook}`, the kind and the name. Ids differ between servers; names
  do not.
- **A field the file leaves out is left alone.** `apply` changes only the fields the
  file names.

Detection rules are not in the document: they stay in their own files, with
`trailgrep rules sync`. Users, API keys, service accounts and single sign-on are not in it
either, because they are about people and credentials. `--kinds roles,sinks` limits any
of the three commands to some kinds.

### Compare and apply

`config diff` says what differs between the file and the server. It exits with status 0
when nothing differs and with status 1 when something does, or when the comparison
could not be made. A CI job can use it to detect drift:

```bash
trailgrep config diff -f trailgrep.yaml
```

```text
~ update  sinks/soc-webhook  (min_severity)
+ create  saved_queries/Failed console sign-ins
1 to create, 1 to update, 0 to delete, 4 unchanged.
```

```text
trailgrep: The server differs from trailgrep.yaml: 1 to create, 1 to update, 0 to delete. `trailgrep config apply -f trailgrep.yaml` makes it match.
```

`config apply` shows the same plan and carries it out, in an order in which everything
an object refers to exists before the object. `--dry-run` shows the plan and stops.

```bash
trailgrep config apply -f trailgrep.yaml
```

```text
~ updated  sinks/soc-webhook
+ created  saved_queries/Failed console sign-ins
Applied 2 of 2 changes; 4 unchanged.
```

Applying the same file again changes nothing:

```text
Nothing to do, the server matches trailgrep.yaml: 0 to create, 0 to update, 0 to delete, 6 unchanged.
```

| Option of `config apply` | Meaning |
|---|---|
| `-f FILE`, `--file FILE` | The document, or `-` for standard input. Required |
| `--dry-run` | Show the plan and change nothing |
| `--prune` | Also delete what the server has and the file has not |
| `--yes` | Do not ask before deleting |
| `--secrets-file FILE` | A YAML file of `NAME: value` lines for the secrets |
| `--update-secrets` | Also send the secrets you gave to objects that are otherwise unchanged |
| `--skip-checks` | Save a new connection even when its checks fail |
| `--kinds A,B` | Only these kinds |

Without `--prune`, `apply` never deletes. With it, an object that the server has and the
file has not is deleted, but only for the kinds the file lists, and never an index, a
lookup table or a setting: those hold data, and a missing line must not remove data.
A plan that deletes asks first. In a script pass `--yes`; without it and without a
terminal the command refuses with status 2:

```text
trailgrep: Nothing was changed: the plan deletes 1 object (--prune). Look at it with --dry-run, then pass --yes.
```

When one change fails, the others are still applied, the failed one is printed with the
reason, and the command exits with status 1. Run it again after you fix the cause.

### Secrets

The value of `{secret_ref: NAME}` comes from `--secrets-file`, or else from the
environment variable `TRAILGREP_CONFIG_SECRET_` followed by the name. `apply` reads no
other environment variable for a secret, so a document cannot make it send your API key
somewhere.

- An object that exists keeps its stored secret when you give no value.
- A new object needs the value. `apply` checks this first and changes nothing when a
  value is missing (status 2):

```text
trailgrep: Nothing was changed: 1 secret has no value. Give SINKS_SOC_WEBHOOK_CONFIG_HMAC_SECRET in --secrets-file, or set TRAILGREP_CONFIG_SECRET_SINKS_SOC_WEBHOOK_CONFIG_HMAC_SECRET.
```

- The server never shows a stored secret, so `diff` cannot tell whether a secret
  changed. To replace one, give the new value and pass `--update-secrets`.

### A GitOps workflow

Keep `trailgrep.yaml` and the folder of rule files in one repository. The first time,
export and commit:

```bash
trailgrep config export --out trailgrep.yaml
git add trailgrep.yaml rules
git commit -m "Trailgrep configuration"
```

On every pull request, CI checks the files and shows what would change. These commands
read from the server and change nothing:

```bash
trailgrep rules validate rules
trailgrep rules test rules
trailgrep rules sync rules --dry-run
trailgrep config apply -f trailgrep.yaml --dry-run
```

After the merge, CI applies both:

```bash
trailgrep rules sync rules
trailgrep config apply -f trailgrep.yaml --yes
```

On a schedule, a job detects changes that someone made by hand in the web app. It fails
when the server no longer matches the repository:

```bash
trailgrep config diff -f trailgrep.yaml
```

Each CI job needs `TRAILGREP_API_URL` and `TRAILGREP_API_KEY`, and the apply job needs the
secrets of new objects as `TRAILGREP_CONFIG_SECRET_` variables from the secret store of
your CI system. `diff` and `--dry-run` only read, so the key of the pull request job
needs no write permission. It must be able to read every kind in the file, which
takes `users:read` for the roles and `settings:read` for the settings and playbooks.
The built-in role `reader` has neither, so create a role for the job, or limit the job
with `--kinds`. A kind the key may not read stops `diff` and `apply` with status 1 and a
message that names the kind. `export` leaves such a kind out and says so in a note.

> **Note** The outputs in this section come from test runs on data directories: export
> from one, apply to an empty one, export again, and compare. Applying pull and bucket
> connections, storage accounts and lookup tables that refresh from a URL was not
> tested, because the test environment has no network. No CI system ran these commands.

## trailgrep backup

`backup` writes every SQLite database of the data directory to one file. It uses
SQLite's online backup, so the server may keep running.

```bash
trailgrep backup trailgrep-backup.tar.gz
```

```text
Backup written to trailgrep-backup.tar.gz (13.9 KB).
  connections.db                  57.3 KB  sha256 7d052c74ed41c614
  detect.db                       53.2 KB  sha256 2a6b352b3925bc87
  trailgrep.db                      606.2 KB  sha256 242f656c51143856
  reports.db                      36.9 KB  sha256 9d0fb87308e62158
Store schema version 7, Trailgrep 0.1.0.
Not in the backup: the secret key. Without TRAILGREP_SECRET_KEY the saved credentials in this backup cannot be read.
```

A name that ends in `.tar` is not compressed. The command does not replace a file that
exists; pass `--force` for that. The backup does not hold the secret key, the lookup
table files or the events in the engine. Back those up separately. It does hold some
event data: `detect.db` stores the per-minute counts of streaming rules with up to five
sample events each, and they are not encrypted.

## trailgrep restore

`restore` puts the databases of a backup file into the data directory. Stop the server
first. Check a file without writing anything:

```bash
trailgrep restore --check trailgrep-backup.tar.gz
```

```text
The backup trailgrep-backup.tar.gz is complete: written 2026-12-24T07:58:12Z by Trailgrep 0.1.0, store schema version 7.
  connections.db                  57.3 KB  sha256 7d052c74ed41c614
  detect.db                       53.2 KB  sha256 2a6b352b3925bc87
  trailgrep.db                      606.2 KB  sha256 242f656c51143856
  reports.db                      36.9 KB  sha256 9d0fb87308e62158
```

Then restore into an empty data directory:

```bash
trailgrep restore trailgrep-backup.tar.gz
```

```text
Restored 4 databases into /srv/trailgrep/data from a backup written 2026-12-24T07:58:12Z.
  connections.db                  57.3 KB  sha256 7d052c74ed41c614
  detect.db                       53.2 KB  sha256 2a6b352b3925bc87
  trailgrep.db                      606.2 KB  sha256 242f656c51143856
  reports.db                      36.9 KB  sha256 9d0fb87308e62158
Start the server with the same TRAILGREP_SECRET_KEY as the server the backup came from.
```

The file is checked against its checksums before anything is written, and a backup from
a newer Trailgrep is refused. A data directory that is not empty is refused with status 1.
With `--force` the restore goes ahead, and what it replaces is kept in a
`replaced-<time>` folder inside the data directory.

> **Note** The three commands were run on a small test data directory, without a stand-in
> engine. `--force` was not run.

## trailgrep engine verify

Run `trailgrep engine verify` on the built-in engine to inventory each live
index and check for unresolved publication receipts. Add `--deep` to read
the token index and decode every live chunk. This may read the entire stored
index from the bucket. Run the deep check outside a timed benchmark.

```bash
trailgrep engine verify --index main --deep --json
```

The command returns status 1 if an index fails validation or any receipt is
unresolved. It also does when what is stored of an index can be read as two
different indexes: the row says `Can be read in two ways. Run engine repair to see
why.`, and `"undecided"` in the JSON form holds the sentences that
`trailgrep engine repair` prints for it. And it does when a segment holds events
that a deletion had taken out of the index, which a copy that keeps removed files
can store again: the row says `Holds events that were deleted. Make the deletion
again.`, and `"deleted_events"` in the JSON form names the segment, the number of
events and the filter of the deletion. `trailgrep engine repair` prints the same
and removes nothing. Without `--index` it also returns status 1 when segments are stored
under the name of an index that has no settings (`index.json`): no index is listed
for them and nothing reads them, which is what a copy that came without the
settings looks like. The row of such an index says `SettingsMissing`. An engine
that holds nothing verifies with status 0 and prints `No indexes to verify.` The
command reports segment bytes, which exclude obsolete objects, sidecars and
checkpoints. The check does not alter the data. Compare against an independent
source manifest to detect a missing source file that was never indexed.

## trailgrep engine show

`engine show` says which search engine the deployment uses, where it is, whether it
answers, and what is in it. It talks to the engine itself, so it works when the server
is stopped, and it does not work through `--api-url`.

```bash
trailgrep engine show
```

```text
provider      chunk
address       /srv/trailgrep/data/chunks
answers       yes
index prefix  trailgrep-
chunk reader  native (the library written in Rust)
chunk writer  native (the library written in Rust)
indexes       1
events        6000

INDEX       EVENTS  PROFILE
cloudtrail  6000    lean
```

The engine is the one `--engine` and `--engine-url` name, else `TRAILGREP_ENGINE` and
`TRAILGREP_ENGINE_URL`, else the built-in engine with its folder in the data
directory. The exit status is 1 when the engine does not answer.

The rows `chunk reader` and `chunk writer` are printed for the built-in engine only.
They say which code reads chunks and which writes them:
`native (the library written in Rust)`, `Python`, or `Python (the reference format)`.
With `--json` they are `chunk_reader` and `chunk_writer`: `native`, `python` or
`reference`. [The chunk engine](../operations/chunk-engine.md) says how to choose.

`engine show` waits for the engine no longer than `doctor` does. An engine that says it
is there and then does not list its indexes fails the command with
`could not list its indexes` and `the listing has not answered for 5 seconds`.

When the built-in engine reads through search nodes, the row `search nodes` says how
many of them answer, and a row `search node` follows for each one: its worker count,
`at capacity`, `does not answer`, or `no host has this name`. The nodes are asked side
by side and have 4.5 seconds together. A node that has not said what it is by then is
listed as `does not answer`, also when it took the connection and is still sending its
answer; the command does not wait for it and ends. At most 64 nodes are asked at once.
A node that was not reached in the 4.5 seconds, because that many others were silent,
is listed as `was not asked`: nothing is known of it.

When the look at the nodes as a whole takes longer than a health check may take (30
seconds unless the check bound of [Health](../operations/health.md) is set), the row
says `could not be asked: no answer within 30 seconds` and the command goes on with
the indexes. A name that is slow to look up can cause this. With `--json` the nodes
are in `search_nodes`. When they could not be asked that key is absent and
`search_nodes_error` says why.

The address of a service with no engine named is refused, because the engine that is
used then keeps a folder:

```bash
trailgrep --engine-url http://127.0.0.1:7280 engine show
```

```text
trailgrep: --engine-url is the address of a service (http://127.0.0.1:7280) and no engine is named. The engine that is used then is Trailgrep's own (chunk), which keeps its indexes in a folder or a bucket. Name the engine of that service with --engine or TRAILGREP_ENGINE, for example quickwit.
```

## trailgrep engine move

`engine move` copies every index of the deployment from the engine in use to another
one, checks that both hold the same number of events on every day and that they are
the same events, and prints the two settings to change. The engine in use is only
read. Stop the server first.

```bash
trailgrep engine move --to quickwit --to-url http://search.example.com:7280 --dry-run
trailgrep engine move --to quickwit --to-url http://search.example.com:7280
```

The second command printed:

```text
Moving from chunk at /srv/trailgrep/data/chunks to quickwit at http://search.example.com:7280.

INDEX       EVENTS  PROFILE  RETENTION  ON TARGET  ACTION
cloudtrail  6000    lean     for ever   no         copy
note: cloudtrail: 2000 of 6000 events copied
note: cloudtrail: 4000 of 6000 events copied
note: cloudtrail: 6000 of 6000 events copied

INDEX       STATUS  SOURCE  TARGET  DAYS COMPARED  RESULT
cloudtrail  moved   6000    6000    1              verified

Every index verified. To use the new engine, change these two settings and restart the server:
  engine: quickwit
  engine_url: http://search.example.com:7280
or, in the environment of the server:
  TRAILGREP_ENGINE=quickwit
  TRAILGREP_ENGINE_URL=http://search.example.com:7280
The engine in use (chunk at /srv/trailgrep/data/chunks) was not changed. To go back, set the two settings to it again and restart the server.
```

`--dry-run` prints the first table and writes nothing. `--index` moves one index;
repeat it for more. Running the command again copies only what is missing. An index
that is on the new engine with the same counts shows `compare, already there` in the
first table: it is not copied again, and its events are read on both engines and
compared before it is called verified. An index
that is on the new engine with other contents is left alone and reported, until
`--force` deletes it there and copies it whole. That includes an index with the same
number of events on every day and other events. An index of an engine in use that
changed while it was copied (something still wrote to it, or deleted from it) is not
verified either: the command names the days and how many events each held then and
holds now. The exit status is 1 when an index did not verify.
[Move to another search engine](../operations/move-engines.md) has the whole
procedure, what is checked, what to do when the engine in use changed, and how to go
back.

> **Note** This output is from a run on one laptop, from the built-in engine in a
> folder to a stand-in that answered for Quickwit at `http://search.example.com:7280`.
> [Chunk engine](../operations/chunk-engine.md) has a run from a real Quickwit node to
> the built-in engine. A move to a real Quickwit node was not run.

## trailgrep engine compact

`engine compact` does at once what the built-in engine does by itself while events are
ingested: it merges the segments of an index up to `TRAILGREP_CHUNK_SEGMENT_CHUNKS`
chunks each, writes a segment again whose word index is in one piece, and writes the
footers object of an index that is in a bucket. Searches and ingest go on while it
runs.

```bash
trailgrep engine compact
```

```text
INDEX       EVENTS  MERGES  SEGMENTS BEFORE  SEGMENTS  BYTES BEFORE  BYTES  RESULT
cloudtrail  6000    1       6                1         100100        35363  done
```

Run it after changing the sizes of the engine, or after an upgrade that changes how a
segment is written. A second run finds nothing to merge. `--index` names one index;
repeat it or separate names with commas. `--json` prints the same numbers for each
index. An index is written again in full at most, so the command takes about as long
as ingesting it did. The exit status is 1 when an index could not be merged, and 2 for
an index that does not exist or an engine other than the built-in one.
[Chunk engine](../operations/chunk-engine.md) explains segments and their sizes.

> **Note** The command was run on this page's index of 6,000 events in a folder. On an
> index in a bucket it is tested against in-memory stand-ins.

## trailgrep engine repair

`engine repair` lets an index of the built-in engine go on after it lost a segment.
The engine keeps a commit record of the segments that are part of an index. When a
segment the record names is no longer stored, searches of the index fail and say so,
because an answer would lack the events of that segment. Put the segment back when
you can. When you cannot, this command writes a record of the segments that are
stored:

```bash
trailgrep engine repair --index main
```

```text
INDEX  LOST SEGMENTS  WITHOUT RECEIPT  RESULT
main   1              0                goes on without them
main: gave up the segment 001a2b214d9dc-69355bd7b8b9
```

Searches work again, and the events of the segments it gave up are gone from the
index. `--index` is required, so that the command never guesses; repeat it or
separate names with commas. With `--json`:

```json
{
  "provider": "chunk",
  "url": "/srv/trailgrep/data/chunks",
  "indexes": [
    {
      "index": "main",
      "lost_segments": [
        "001a2b214d9dc-69355bd7b8b9"
      ],
      "record_rewritten": true,
      "unacknowledged": [],
      "unacknowledged_action": null
    }
  ]
}
```

| `RESULT` | Meaning |
|---|---|
| `goes on without them` | Segments were lost. A record without them was written, and one line names each segment that was given up |
| `wrote its commit record again` | With `--without-record`: the record was gone or could not be read, and it was written again from the segments that are stored |
| `nothing was lost` | The index was whole. Nothing was changed |

When the record itself is gone or cannot be read, the command stops, changes nothing
and prints why, with exit status 1. The record said which merges and deletions were
completed, and the stored segments alone do not. Put the record back from a copy.
When you have none, `--without-record` writes one from the segments that are stored:

```bash
trailgrep engine repair --index main --without-record
```

```text
INDEX  LOST SEGMENTS  WITHOUT RECEIPT  RESULT
main   0              0                wrote its commit record again
main: kept in the index 2 segments of new events (12 events) that have no receipt. The lost record may have named them. If it did not, their writer was not told that they are stored, and events that were sent again are there twice
```

That can bring back events that were deleted. A segment of new events whose receipt is a
reservation or the proof of a cancellation is left out. One with no receipt at all
is kept in the index, because the lost record may have named it: the line under the
table counts those, and `"assumed"` in the JSON form lists each with its events and
bytes.

The column `WITHOUT RECEIPT` counts segments of new events that are stored without a
receipt. They are not part of the index: their writer was stopped before it was
done, or their receipt was lost. The command prints one line for an index that has
some, and `--unacknowledged` says what to do with them:

| `--unacknowledged` | What the command does |
|---|---|
| not given | Counts them and changes nothing. In the JSON form `unacknowledged` lists each with its `segment`, `events` and `bytes` |
| `adopt` | Takes them into the index. Events are stored twice when the writer was stopped and its caller sent them again |
| `drop` | Removes them |

```bash
trailgrep engine repair --index main --unacknowledged adopt
```

```text
INDEX  LOST SEGMENTS  WITHOUT RECEIPT  RESULT
main   0              1                wrote its commit record again
main: took in 1 segment of new events (6 events) that had no receipt
```

The command also stops, changes nothing and ends with status 1 when what is stored
can be read as two different indexes: two stored segments hold the same events and
nothing says which of them counts, or a stored segment says that the commit record
is not the newest the index had. The message names the segments and what you can
choose. [The chunk engine](../operations/chunk-engine.md) shows both messages.

The exit status is 1 when an index could not be repaired, and 2 without `--index`, for
an index that does not exist, for an engine other than the built-in one, and with
`--api-url`: the command talks to the engine itself.
[The chunk engine](../operations/chunk-engine.md) explains the commit record and what
a repair gives up.

> **Note** The command was run on an index of 18 invented events in three segments in a
> scratch folder, after one segment file was moved away by hand, and for
> `--unacknowledged` after the receipt of one segment was. The JSON form is from a
> second run of the same steps, with the id of the segment of the first. The path was
> shortened to `/srv/trailgrep`. For an index in a bucket the engine's part is tested
> with a folder that is read as a bucket; the command itself was not run on a bucket.

## trailgrep node search

`node search` runs a search node of the chunk engine: a process, usually on another
machine, that reads chunks for the searches of a server. It holds nothing of its own.
It reads the indexes where `--engine-url` says, which has to be the place the server
reads, and it answers only requests signed with `TRAILGREP_CLUSTER_KEY`.

```bash
trailgrep node search --listen 127.0.0.1:8291 --workers 2
```

```text
Search node on http://127.0.0.1:8291: 2 worker processes, reading /srv/trailgrep/index. Ctrl-C stops it.
```

`--listen` is the address the node listens on (default `127.0.0.1:8291`; use the
address of the machine, or `0.0.0.0:8291`, when the server is elsewhere). `--workers`
is the number of processes that read chunks, by default what
`TRAILGREP_CHUNK_SCAN_WORKERS` says, else one for each processor of the machine, at
most 64. The
server uses the nodes named in `TRAILGREP_CHUNK_SEARCH_NODES`. `GET /healthz` on the
node answers without a signature, for a load balancer or a container platform.

## trailgrep node ingest

`node ingest` ingests the files under a path together with every other node that was
started with the same arguments. The files are spread over parts, a worker process
takes a part that nobody holds, and what is done is written next to the index, so no
file is read by two nodes and a node that is started later goes on where the job stands.

```bash
trailgrep node ingest /srv/trailgrep/logs --source aws:cloudtrail --index cloudtrail --all-files --workers 2
```

```text
Ingested 6 files, 6000 events (2.1 MB) into cloudtrail in 1.0 s with 2 processes.
Job cloudtrail-33765069. `trailgrep node status` shows where it stands.
```

The path is a folder every node sees or a bucket address (`s3://`, `gs://`, `az://`).
`--workers` is the number of worker processes of this node, by default what
`TRAILGREP_INGEST_WORKERS` says, else one for each processor of the machine, at most
64. `--partitions` is the number of parts of the job (default 64): at most that many worker
processes work at once, over all nodes. `--batch-events` is the number of events in one
request to the engine (default 16000). `--lease-seconds` is how long a part stays held
after its node went away (default 60). `--watch` keeps the node looking for new files
every `--interval` seconds. `--job` names the job; without it the name is made from
the index, the path and the source type. `--state` keeps the job in another bucket or
folder, which an engine other than the chunk engine needs. `--profile` is the profile
of an index the job creates (default `lean`).

A node that is stopped with Ctrl-C writes down how far it got and lets go of its
parts. A node that is killed holds its parts until the lease runs out; then another
node goes on after the last request that was written down. The exit status is 1 when a
worker process failed or a file could not be read. A file that could not be read
because the store failed is read again by the next run, and by a node that watches
after a wait; a file that is damaged is given up after three reads.

With `--watch`, a worker process that cannot open the job because the bucket or the
search engine does not answer says so on the standard error and asks again until it
can; the node is not ready meanwhile. Without `--watch` such a worker ends, and the
node ends with status 1.

## trailgrep node status

`node status` shows how far the job of a source has got and which nodes work on it.
Give it the path, the source type and the index of the job.

```bash
trailgrep node status /srv/trailgrep/logs --source aws:cloudtrail --index cloudtrail --all-files
```

```text
job         cloudtrail-33765069
files       6
done        6
in work     0
failed      0
to retry    0
left        0
events      6000
read        2.1 MB
parts       64
parts held  0
held by     nobody
```

`failed` counts the files whose last read failed. `to retry` counts those of them
that are read again: the store failed when they were read, which uses up none of the
three attempts a damaged file gets. They are among `left` as well. A failed file that
is not under `to retry` was given up.

[Run on several machines](../operations/several-machines.md) says how the nodes, the
server and the bucket fit together, and what happens when a node fails.

> **Note** The three commands were run on this page's small folder with the chunk
> engine in a folder, and with 24 GB of events in a local S3 stand-in. They were not
> run on separate machines.

## Related

- [Run on several machines](../operations/several-machines.md) covers search nodes
  and ingest nodes.
- [Move to another search engine](../operations/move-engines.md) covers a move from
  start to finish.
- [Upgrade and backup](../getting-started/upgrade-and-backup.md) says what else holds
  state and what to expect after a restore.
- [Local quick start](../getting-started/local-quick-start.md) walks through a first run.
- [Secrets](../admin/secrets.md) explains the secret key.
- [Detection as code](../detections/detection-as-code.md) covers the rule files that go
  with the configuration document.
- [Command reference](reference.md) lists every option.
