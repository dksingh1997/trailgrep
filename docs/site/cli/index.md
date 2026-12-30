---
title: Command line
description: Install the trailgrep command, point it at a data directory or a running server, and read its output and exit status.
order: 10
---

# Command line

`trailgrep` is the one command that runs and manages Trailgrep. Use it to start the server, load
logs, search, check and deploy detection rules, and manage users and API keys. It works
from a terminal and from a CI job, and every command works with no server running.

```bash
trailgrep index list
```

```text
NAME        EVENTS  SIZE  PROFILE  RETENTION  EARLIEST              LATEST
cloudtrail  26      -     full     -          2026-12-24T00:00:00Z  2026-12-24T09:30:00Z
main        6       -     full     -          2026-12-24T09:54:00Z  2026-12-24T09:59:00Z
```

> **Note** The outputs on these pages were copied from runs against a test data directory
> that holds a handful of invented events, with a stand-in for the search engine. Sizes
> show as `-` there because the stand-in does not report them. No command on these pages
> was run against a real Quickwit node or a cloud account. Pages say so where that
> matters.

## Install

Trailgrep needs Python 3.9 or later and PyYAML. From a checkout of the repository:

```bash
python3 -m pip install -e .
trailgrep version
```

```text
trailgrep 0.1.0
```

You can also run the command without installing it. This form was used for the test
runs; the `pip install` step itself was not run while writing this page.

```bash
PYTHONPATH=src python3 -m trailgrep version
```

## The commands

| Group | Commands | Page |
|---|---|---|
| Run and check | `serve`, `doctor`, `demo`, `status`, `config show`, `backup`, `restore` | [Run and check the server](server.md) |
| Configuration as code | `config export`, `config diff`, `config apply` | [Run and check the server](server.md#configuration-as-code) |
| Collect | `sources`, `ingest`, `backfill`, `collect`, `connections`, `intake` | [Collect logs](collect.md) |
| Search | `index`, `query`, `fields`, `export`, `tail` | [Search from the terminal](search.md) |
| Detect | `rules`, `packs` | [Detection rules](rules.md) |
| Respond | `alerts`, `cases`, `sinks` | [Alerts, cases and sinks](alerts.md) |
| Administer | `lookup`, `feeds`, `users`, `keys`, `auth`, `usage`, `admin` | [Lookup tables, users and API keys](admin.md) |
| Tools | `mcp`, `bench`, `completion`, `version` | [MCP, benchmarks and completion](tools.md) |

[The command reference](reference.md) lists every command with every option. It is
generated from the same definitions as `trailgrep <command> --help`.

## Where a command runs

A command reaches Trailgrep in one of two ways.

**On a data directory.** This is the default. The command opens the data directory
itself, does its work through the same code as the API, and exits. No server has to run.
The data directory comes from `--data-dir`, then `TRAILGREP_DATA_DIR`, then `./trailgrep-data`.
The search engine has to be reachable for anything that reads or writes events. Which
engine it is comes from `--engine`, then `TRAILGREP_ENGINE`, then `chunk`, the engine
that is part of Trailgrep. Its address comes from `--engine-url`, then
`TRAILGREP_ENGINE_URL`, then the usual address of that engine: the folder `chunks` in
the data directory for `chunk` and `http://127.0.0.1:7280` for Quickwit. See
[Search engines](../operations/search-engines.md). On a data directory the command acts
as a system administrator: whoever can read the directory already owns the data.

**Through a running server.** Give `--api-url` (or set `TRAILGREP_API_URL`) and the command
sends API requests instead. Send an API key with `--api-key` or `TRAILGREP_API_KEY`. The
key's roles decide what the command may do.

```bash
export TRAILGREP_API_URL=https://trailgrep.example.com
export TRAILGREP_API_KEY=tgk_your_key
trailgrep alerts list --since -24h
```

> **Note** The form with `--api-url` is tested with a scripted stand-in for the HTTP
> layer, not against a server on a socket.

Two commands do work that a server cannot do for them: `ingest` and `collect run`. With
`--api-url` they stop with status 2 and say so, instead of quietly working on a local
data directory.

Commands that need no stored state run on this machine whatever `--api-url` says:
`serve`, `sources`, `rules validate`, `rules test`, `rules import-sigma`, `config show`,
`bench`, `completion` and `version`. `mcp` is the exception the other way: it always
forwards to a server. See [MCP, benchmarks and completion](tools.md).

A server that runs on the same data directory is fine: commands on the data directory
and the server share the stored state. Background work belongs to the server, so a
command that queues work (for example `backfill start`) tells you when nothing will pick
it up.

## Global options

Every command takes these, before or after the command name.

| Option | Environment variable | Meaning |
|---|---|---|
| `--data-dir DIR` | `TRAILGREP_DATA_DIR` | The data directory. Default `./trailgrep-data` |
| `--engine NAME` | `TRAILGREP_ENGINE` | Which search engine to use: `chunk`, `quickwit` or `package.module:Class`. Default `chunk`, the built-in engine, which needs no service |
| `--engine-url URL` | `TRAILGREP_ENGINE_URL` | Where the search engine is. For `chunk`, a folder or a bucket; default: `chunks` in the data directory. For `quickwit`, the URL it listens at; default: `http://127.0.0.1:7280`. The URL of a service is refused when no engine is named |
| `--api-url URL` | `TRAILGREP_API_URL` | Talk to a running server instead of opening the data directory |
| `--api-key KEY` | `TRAILGREP_API_KEY` | The API key to send with `--api-url` |
| `--json` | | Print machine-readable JSON |
| `--debug` | | Show a traceback and the server's log lines when something fails |

> **Note** `trailgrep serve` passes its data directory to the server, so the server and the
> other commands agree: `./trailgrep-data` unless you say otherwise. Starting the server
> module directly with `python3 -m trailgrep.server` is different: on its own it uses
> `./data`. Set `TRAILGREP_DATA_DIR` once in your shell and both forms agree.
> `trailgrep config show` prints the directory a command uses.

## Output

Lists print as aligned plain-text tables and single items as `name  value` lines. A
missing value shows as `-`. Long cells are cut with `...`; use `--json` to get everything.

```bash
trailgrep index describe cloudtrail
```

```text
name          cloudtrail
profile       full
events        26
size          -
earliest      2026-12-24T00:00:00Z
latest        2026-12-24T09:30:00Z
retention     kept for ever
legal hold    no
source types  aws:cloudtrail
description   -
built in      no
created       -
```

`--json` prints what the API returns. A list is an object with `items`:

```bash
trailgrep index list --json
```

```json
{
  "items": [
    {
      "name": "cloudtrail",
      "builtin": false,
      "profile": "full",
      "retention_days": null,
      "retention_engine_days": null,
      "retention_applied": null,
      "retention_applied_at": null,
      "legal_hold": {
        "on": false,
        "reason": null,
        "reference": null,
        "by": null,
        "at": null,
        "until": null
      },
      "description": null,
      "created_at": null,
      "events": 26,
      "size_bytes": null,
      "earliest_at": "2026-12-24T00:00:00Z",
      "latest_at": "2026-12-24T09:30:00Z",
      "sources": [
        "aws:cloudtrail"
      ]
    }
  ]
}
```

The command line follows the pages of a list before it prints, so you get one object
and no cursor. Some lists have a cap: `--limit` for alerts and cases (default 100), 500
backfills, and 1,000 connections, sinks and lookup tables. A list that stops at its cap
with more to list says so: a note on standard error, and `"more": true` beside `items`
in the object of `--json`. A list that is whole has neither. The example above is
shortened to one item.

`trailgrep query` also takes `--format csv`, and `trailgrep export` writes CSV or JSON lines to
a file. See [Search from the terminal](search.md).

Results go to standard output. Notes and errors go to standard error, so a pipe or a
redirect receives only the result.

## Errors and exit status

A failure prints one line on standard error that starts with `trailgrep:` and holds the
message of the API, then the command exits with a status other than zero.

```bash
trailgrep index describe nope
```

```text
trailgrep: No such index. Nothing is stored at /v1/indexes/nope.
```

| Status | Meaning |
|---|---|
| 0 | Success |
| 1 | The command ran and failed: the server refused it, something was not found, a delivery failed |
| 2 | Bad usage: an unknown option, a value that cannot be read, a file that does not exist |
| 3 | Validation or test failures, from `rules validate`, `rules test` and `doctor` |

A script can tell "the rules are wrong" (3) from "the command line is wrong" (2) and
from "the server said no" (1). Ctrl-C ends a command with status 130. `SIGTERM`, which
`docker stop`, Kubernetes and `systemctl stop` send, does what Ctrl-C does; a command
that has nothing to finish then ends with status 143.

Add `--debug` to see a Python traceback and the server's log lines. Without it you never
get a traceback.

## Times

Options that take a time (`--start`, `--end`, `--from`, `--to`, `--since`) accept four
forms.

| Form | Example |
|---|---|
| RFC 3339 | `2026-12-24T10:00:00Z` |
| Epoch seconds | `1798106400` |
| The current time | `now` |
| An offset from now | `-15m`, `-24h`, `-7d`, `-2w`, `-1y` |

The units of an offset are `s`, `m` (minutes), `h`, `d`, `w` (7 days) and `y` (365
days). Where a command says so, `--start all` means from the first event.

```bash
trailgrep query '@index=cloudtrail eventName=ConsoleLogin' --start yesterday
```

```text
trailgrep: --start: 'yesterday' is not a time. Use RFC 3339 (2026-12-24T10:00:00Z), epoch seconds, now, or an offset such as -15m, -24h, -7d, -2w, -1y.
```

## Related

- [The Python SDK](../sdk/index.md) calls the same API from a script or a notebook.
- [Detection as code](../detections/detection-as-code.md) uses `rules validate`,
  `rules test` and `rules sync` in CI.
- [API keys](../admin/api-keys.md) explains keys and roles.
