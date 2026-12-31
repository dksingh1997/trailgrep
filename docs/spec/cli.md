# Spec: command line

Status: v0, 24 Dec 2026. One executable, `trailgrep`, entry point `trailgrep.cli.entry:program`, which runs
`trailgrep.cli.main:main`.
Standard library `argparse`. Every command takes `--json` for machine-readable output and
exits non-zero on failure. The command tree is built in `trailgrep.cli.parser`; when this page
and the parser disagree, the parser is right. The page generated from the parser, with every
option and its help text, is `docs/site/cli/reference.md`.

Global options: `--data-dir` (env `TRAILGREP_DATA_DIR`, default `./trailgrep-data`),
`--engine` (env `TRAILGREP_ENGINE`, default `chunk`), `--engine-url` (env
`TRAILGREP_ENGINE_URL`), `--api-url` and
`--api-key` (env `TRAILGREP_API_URL`, `TRAILGREP_API_KEY`) for commands that talk to a running
server instead of opening the data directory themselves, and `--debug`, which shows a
traceback and the server's log lines when something fails. A global option may come before
or after the command.

`--engine` names the search engine: `chunk`, Trailgrep's built-in engine, which needs no
service and is the default; `quickwit`; or a provider of your own written as
`package.module:Class`. `--engine-url` is where that engine is. For `chunk` it is a folder,
by default `chunks` in the data directory (`./trailgrep-data/chunks`), or a bucket such as
`s3://bucket/prefix`. For `quickwit` it is the URL the service listens at, by default
`http://127.0.0.1:7280`. The URL of a service with no engine named is refused, with a
message that says to name the engine.

## 1. Commands of v0

| Command | What it does |
|---|---|
| `trailgrep serve [--listen 127.0.0.1:8280] [--no-workers] [--failover]` | Run the API, web app, ingest workers and detection scheduler in one process. `--no-workers` serves only the API and web app. `--failover` waits for exclusive local ownership before opening the store and listening. |
| `trailgrep doctor` | Check Python, the engine, the data directory and object storage access; print fixes |
| `trailgrep demo [--size 200MB] [--remove]` | Generate sample logs, ingest them, load the starter rules, print the URL. `--remove` takes the demo data out again |
| `trailgrep sources list [--category <name>]` / `trailgrep sources show <type>` | Built-in source types and their setup notes |
| `trailgrep index list` / `trailgrep index create <name> [--profile <profile>] [--retention-days N] [--description <text>]` / `trailgrep index describe <name>` / `trailgrep index delete <name> [--yes]` | Manage indexes. The profile is `full`, `lean` (the default), `compact` or `slim` |
| `trailgrep ingest <path or s3://url> --source <type> --index <name> [--profile <profile>] [--watch] [--interval <seconds>] [--workers N] [--all-files] [--retry-failed]` | Read log files, parse, normalize and index them. The index is created when missing, with the profile given (default `lean`). A file that failed three times for what it holds is given up and named by every run; `--retry-failed` reads such files again |
| `trailgrep backfill start --rule <id> [--from <t>] [--to <t>]` / `trailgrep backfill status [<id>]` | Index older objects for an index rule |
| `trailgrep collect run [--rule <id>]` | Run the due work of every connection once: pull collectors, new files and pending backfills (the server does this on a schedule) |
| `trailgrep query '<text>' [--start -1h] [--end now] [--limit 100] [--max-scan N] [--format table\|json\|csv]` | Run a query |
| `trailgrep fields <index> [--start -1h] [--end now] [--sample 1000] [--top 3]` | Most common fields in an index, from a sample of its newest events |
| `trailgrep rules validate <paths> [--strict]` | Check rule YAML files against the schema and parse their queries. `--strict` also requires a test that expects an alert and one that expects none |
| `trailgrep rules test <paths> [--quiet] [--strict]` | Run the inline tests of each rule |
| `trailgrep rules list [--status <status>] [--severity <severity>] [--tag <tag>]` / `trailgrep rules sync <folder, archive or git url> [--dry-run] [--no-prune] [--ref <name>]` / `trailgrep rules enable\|disable <id>` | Manage rules. A sync is all or nothing and removes rules an earlier sync created that are gone now, unless `--no-prune` is given |
| `trailgrep rules import-sigma <paths> [--out <dir>] [--force] [--source-type <type>]` | Convert Sigma rules to Trailgrep rules |
| `trailgrep rules backtest <path> --start <t> --end <t>` | Run a rule over history and report what it would have raised |
| `trailgrep alerts list [--since -24h] [--severity high] [--status <status>] [--rule <id>] [--limit 100]` / `trailgrep alerts show <id>` | Read alerts |
| `trailgrep sinks list\|test <id>` | List the alert destinations with their health; send a marked test alert through one |
| `trailgrep lookup put <name> <file> [--key-column <name>] [--key-type <type>] [--description <text>]` / `trailgrep lookup list` / `trailgrep lookup rm <name> [--force]` | Manage lookup tables. The file is `.csv`, `.jsonl`, `.json` or `.mmdb`; the key type is `exact`, `ci` (ignore case) or `cidr` |
| `trailgrep keys create --name <n> --role <role> [--user <user>] [--expires-in-days N]` / `trailgrep keys list` / `trailgrep keys revoke <id>` | Manage API keys. A key is printed once, when it is created |
| `trailgrep users list` / `trailgrep users create <username> [--role <role>] [--admin] [--email <address>] [--name <text>] [--password-stdin] [--service]` / `trailgrep users set-role <user> <role>...` | Manage users. `--admin` is the same as `--role admin`. The first administrator of a new installation: `trailgrep users create <username> --admin --email <address> --password-stdin --data-dir <dir>` |
| `trailgrep mcp [--stdio] [--http 127.0.0.1:8281]` | Run the MCP server for AI agents |
| `trailgrep bench <suite> [<options>]` | Run a benchmark suite from `bench/` |
| `trailgrep version` | Print the version |

## 2. Commands added since v0

| Area | Command | What it does |
|---|---|---|
| Health | `trailgrep status` | Show whether the engine, the sources, the rules and the sinks are healthy |
| Settings | `trailgrep config show` | Print the settings in effect and where each one comes from. Secrets are never printed |
| Sources | `trailgrep connections list [--source-type <type>] [--status <status>]` / `trailgrep connections show\|test\|pause\|resume <id>` | List the connections; show one with its health, run its access checks, pause it, resume it |
| Sources | `trailgrep backfill cancel <id>` | Cancel a backfill |
| Search | `trailgrep export '<text>' --out <file> [--start -1h] [--end now] [--format csv\|jsonl] [--fields <a,b>] [--limit N]` | Write a query result to a file. `--out -` writes to standard output |
| Detections | `trailgrep packs list` / `trailgrep packs install <id> [--status <status>] [--force]` | List the shipped rule packs and what is installed; install or upgrade one. New rules start in `staging` unless `--status` says otherwise |
| Triage | `trailgrep cases list [--status <status>] [--limit 100]` / `trailgrep cases show <id>` | Read cases |
| Shell | `trailgrep completion <shell>` | Print a completion script for `bash` or `zsh` |
| Search | `trailgrep tail '<filter>' [--index <name>] [--last N] [--start <time>] [--fields <a,b>] [--count N] [--for <duration>]` | Follow the events that match a filter as they arrive. The filter has no stages. It asks `POST /v1/query/tail` again and again, so an event shows up when the engine has made it searchable |
| Sources | `trailgrep index retention <name> [--days N] [--forever] [--yes]` | Show or set how long an index keeps its events |
| Sources | `trailgrep index hold <name> --reason <text> [--reference <text>] [--until <date>]` / `trailgrep index release <name> --reason <text>` / `trailgrep index holds` | Put an index under legal hold, so that nothing in it is removed or deleted; release the hold; list the indexes under hold |
| Sources | `trailgrep index delete-events <name> --query '<filter>' [--start <time>] [--end <time>] [--reason <text>] [--dry-run] [--yes]` / `trailgrep index deletions <name> [--id <id>]` | Delete the events of an index that match a filter, which cannot be undone; list the deletions and whether the engine has applied them |
| Detections | `trailgrep rules backtest-all [--start <time>] [--end <time>] [--rule <id>] [--pack <id>] [--source-type <type>] [--severity <severity>] [--status <status>] [--index <name>] [--max-rules N] [--step <duration>] [--open-alerts] [--notify] [--yes] [--wait <seconds>] [--job <id>] [--cancel] [--list] [--all]` | Check past data against many rules and list the ones that would have fired. `--open-alerts` opens alerts for them and needs `alerts:write` and an unlimited data scope |
| Triage | `trailgrep cases metrics [--start <time>] [--end <time>]` | Show case figures: opened, resolved, open now and time to resolve |
| Admin | `trailgrep auth password --username <name>` / `trailgrep auth sessions [--username <name>] [--user <user>] [--revoke] [--revoke-others]` | Change your own password; list the sessions of a user, or end them |
| Admin | `trailgrep auth mfa status [--username <name>] [--user <user>]` / `trailgrep auth mfa disable --username <name>` / `trailgrep auth mfa recovery-codes --username <name>` / `trailgrep auth mfa reset <user> [--reason <text>] [--yes]` | Two-step sign-in: show whether it is on, turn your own off, replace your recovery codes, and, for administrators, remove a user's authenticator |
| Admin | `trailgrep admin rotate-secrets [--status]` | Re-encrypt the stored secrets with the current secret key. `--status` shows which key each stored secret is under and changes nothing |
| Cost | `trailgrep usage quote --gb-per-day N [--profile full\|lean\|compact\|slim] [--retention-days N] [--hosted-index]` | Quote what a steady ingest would cost, as `GET /v1/usage/quote` does |
| Cost | `trailgrep usage budget show` / `trailgrep usage budget set [--monthly-gb N] [--warn-at <fractions>] [--on-exceed notify\|pause] [--sink <id>] [--cap <connection>=<GB>]` / `trailgrep usage budget clear` | Show, set or remove the ingest budget of a calendar month |
| Settings | `trailgrep config export [--out <file>] [--kinds <a,b>]` / `trailgrep config diff -f <file> [--prune] [--kinds <a,b>]` / `trailgrep config apply -f <file> [--dry-run] [--prune] [--secrets-file <file>] [--update-secrets] [--skip-checks] [--kinds <a,b>] [--yes]` | Write the configuration of the server as one YAML document; say what differs between such a document and the server; change the server to match it |
| Sources | `trailgrep intake endpoints [--connection <id>] [--listener <id>] [--tool <name>] [--door <name>]` / `trailgrep intake listeners list` / `trailgrep intake listeners add <name> --connection <id> --port N [--protocol udp\|tcp\|tls] [--host <address>] [--allow <cidr>] [--tls-cert <file> --tls-key <file>] [--disabled]` / `trailgrep intake listeners enable\|disable\|remove <id>` | List the ways to send logs in (JSON push, Splunk HEC, OTLP, the Elasticsearch-compatible endpoint and syslog), or with `--tool` print the settings to paste into one forwarder; list the syslog listeners, open a syslog port for a push connection, switch a listener on or off, and remove one |
| Sources | `trailgrep feeds list [--presets]` / `trailgrep feeds show <name>` / `trailgrep feeds add --preset <name> [--every <duration>] [--expire-after <duration>\|never] [--max-age <duration>]` / `trailgrep feeds add <name> --url <url> --type plain\|csv\|misp\|stix\|taxii [--title <text>] [--table <name>] [--option <name>=<value>] [--every <duration>] [--expire-after <duration>\|never] [--max-age <duration>] [--header "<name>: <value>"] [--username <name>] [--password] [--token] [--secret-header <name>] [--allow-http] [--allow-private]` / `trailgrep feeds refresh <name>` / `trailgrep feeds test [<name>] [--preset <name>] [--url <url> --type <type>]` / `trailgrep feeds remove <name>` | Manage threat-intelligence feeds, which the server fetches on a schedule into lookup tables: list them or the built-in ones, show one, add a built-in feed or one of your own, fetch one now, fetch and parse one without saving anything (`test` takes the options of `add`), and stop fetching one. A password, a token and the value of a secret header are asked for or read from standard input, never taken from the command line |
| Scale | `trailgrep node search [--listen 127.0.0.1:8291] [--workers N]` / `trailgrep node ingest <path or url> --source <type> --index <name> [--job <name>] [--workers N] [--partitions N] [--batch-events N] [--lease-seconds N] [--state <url>] [--profile <profile>] [--watch] [--interval <seconds>] [--all-files] [--forget]` / `trailgrep node status <path or url> --source <type> --index <name> [--job <name>] [--partitions N] [--state <url>] [--all-files]` | Run the chunk engine on several machines. `node search` reads chunks for the searches of a server that names it among its search nodes. `node ingest` works on the files of a source together with every other node started with the same arguments, and no file is read by two of them; with `--forget` it ingests nothing and removes what the job has written down as done, for an index that was deleted. `node status` shows how far the job has got. `docs/spec/cluster.md` has the rules |
| Engine integrity | `trailgrep engine verify [--index <name>] [--deep]` | Check the built-in engine directly. Report live segment, chunk, byte and event totals, plus unresolved receipts. With `--deep`, validate token indexes and decode every live chunk. Verification is read-only and returns status 1 on failure or an empty inventory. |
| Engine | `trailgrep engine show` / `trailgrep engine move --to <provider> [--to-url <url>] [--index <name>] [--dry-run] [--force]` / `trailgrep engine compact [--index <name>]` / `trailgrep engine repair --index <name> [--without-record] [--unacknowledged adopt|drop]` | Show which search engine the deployment uses and what is in it; copy every index to another engine and verify the copy; merge the segments of the built-in engine now; go on with an index of the built-in engine that has lost segments or its commit record, and count, take in or remove segments of new events that have no receipt. All four use the engine directly. `compact` and `repair` are refused for an engine that keeps no segments of its own. `docs/spec/chunk-engine.md`, sections 4.6 and 4.8 |

## 3. Backup and restore

Two more commands, added with the `trailgrep.server.backup` module:

```text
trailgrep backup <file> [--force]
trailgrep restore <file> [--force] [--check] [--credentials-as-of-backup]
```

- `backup` writes one tar file (gzip unless the name ends in `.tar`) with a manifest and a
  copy of every SQLite database in the data directory. Each copy is made with SQLite's
  online backup, so the server may be running. `--force` replaces a file that exists.
- The file never holds the secret key, and never holds files that are not SQLite databases
  (lookup table files, collected objects, demo logs) or the engine's data.
- `restore` checks the size and the SHA-256 of every database against the manifest, refuses
  a backup written by a newer Trailgrep, and refuses a data directory that is not empty.
  With `--force` it restores anyway and moves what it replaces into a `replaced-<time>`
  folder inside the data directory. `--check` only checks the file and writes nothing.
- `restore` over the store of the workspace keeps what took access away since the backup
  (a key revoked, a user deleted) taken away and lists it; `--credentials-as-of-backup`
  leaves keys, users and roles as the backup has them. Every session of the backup is
  ended, and the restore is one audit event, `workspace.restored`.
- `restore` into a data directory without that store has nothing to compare with: the
  API keys, users, single sign-on connections and SCIM tokens of the backup are held
  (401 `credentials_held`) until `trailgrep admin acknowledge-restore` or
  `POST /v1/admin/restore/acknowledge` by a caller who is not held releases them. The
  key of `TRAILGREP_ADMIN_API_KEY`, what is made after the restore and the tokens of
  push receivers are not held. With `--credentials-as-of-backup` nothing is held.

## 4. Times and exit codes

Times (`--start`, `--end`, `--from`, `--to`, `--since`) accept RFC 3339, epoch seconds,
`now`, or a relative offset such as `-15m`, `-24h`, `-7d`.

Exit codes: `0` success, `1` failure, `2` bad usage, `3` validation or test failures
(`rules validate`, `rules test`, `doctor`), `130` after Ctrl-C, `143` after `SIGTERM`.

`SIGTERM` is what Ctrl-C is, from the first moment of the process
(`trailgrep.cli.entry`): a command that stops cleanly on Ctrl-C does so on `SIGTERM`
and returns what it returns then. Without that a command that is the first process of a
container, which gets no signal it has not asked for, did not stop at all until it had
set its own way of stopping, and a command that sets none never did.
