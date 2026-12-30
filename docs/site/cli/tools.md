---
title: MCP, benchmarks and completion
description: Start the MCP bridge for AI agents, run a benchmark suite from a checkout, and turn on shell completion for the trailgrep command.
order: 80
---

# MCP, benchmarks and completion

These are the commands that do not manage data: the bridge that lets an AI agent use
Trailgrep, the benchmark runner, shell completion and the version.

```bash
trailgrep version
```

```text
trailgrep 0.1.0
```

## trailgrep mcp

`mcp` runs the MCP server that agents connect to. It holds no data and no permissions of
its own: it forwards each message to the API server with your API key, so the roles of
the key decide what an agent can see and do.

```bash
export TRAILGREP_API_URL=https://trailgrep.example.com
export TRAILGREP_API_KEY=tgk_your_key
trailgrep mcp
```

| Option | Meaning |
|---|---|
| `--stdio` | Talk over standard input and output. This is the default |
| `--http HOST:PORT` | Serve the same bridge on a local port instead, for example `127.0.0.1:8281` |

Unlike the other commands, `mcp` always needs a running server. Without `--api-url` and
`TRAILGREP_API_URL` it uses `http://127.0.0.1:8280`. Without an API key it exits with
status 2:

```text
trailgrep mcp: no API key. Set TRAILGREP_API_KEY or pass --api-key. Create a key with the role `agent` in Settings, API keys.
```

Create a key for an agent with `trailgrep keys create --name my-agent --role agent`. See
[the MCP server](../ai/mcp.md) for client configuration and the tools.

> **Note** The hand-off from `trailgrep mcp` to the bridge is tested with in-memory streams
> and a stand-in for the HTTP call. It was not run against a live server. The `--http`
> listener is started in the tests on a free port of `127.0.0.1`. It answers only a
> request whose `Host` header names it, and it refuses an address that is not loopback;
> see [the MCP server](../ai/mcp.md#the-local-http-bridge).

## trailgrep bench

`bench` runs one benchmark suite from the `bench/` folder of the source repository. The
benchmarks ship with the repository, not with the installed package, so run the command
from a checkout.

```bash
trailgrep bench ingest --data /data/bench --workers 8
```

Everything after the suite name goes to the suite as its own options.

| Suite | Short name |
|---|---|
| `b0_correctness` | `correctness` |
| `b1_ingest` | `ingest` |
| `b2_index_size` | `index-size` |
| `b3_freshness` | `freshness` |
| `b4_latency` | `latency` |
| `b5_baselines` | `baselines` |

A name that is not a suite fails with status 2 and lists the suites:

```text
trailgrep: No benchmark suite is named nope. The suites are: b0_correctness, b1_ingest, b2_index_size, b3_freshness, b4_latency, b5_baselines.
```

When a suite stops with a status other than zero, `bench` reports it and exits with
status 1, or with 2 when the suite rejected its options. Outside a checkout the command
fails with status 1 and says that no `bench/harness` folder was found.

> **Note** The command is tested with a stand-in for the suites: the tests check which
> suite and which options it starts. No benchmark was run through `trailgrep bench` for
> this page, so it shows no results. The suites need a running Quickwit node and
> generated data.

## trailgrep completion

`completion` prints a script that completes commands, subcommands and options when you
press Tab. It is generated from the same definitions as the commands, so it never lags
behind them.

Load it in the current shell:

```bash
source <(trailgrep completion bash)
```

To have it in every new shell, add that line to `~/.bashrc`. For zsh use
`trailgrep completion zsh` and `~/.zshrc`. The zsh script loads `bashcompinit` and uses the
same completion function.

The script completes the names of commands and options. It does not complete values such
as index names or rule ids.

> **Note** The scripts are checked by tests for their content: every command and every
> option appears in them. They were not loaded into an interactive bash or zsh while
> writing this page.

## trailgrep version

`version` prints the version of the installed package. It needs no data directory and no
server, so it is a quick way to check that the command is installed.

## Related

- [The MCP server](../ai/mcp.md) and its [tools](../ai/tools.md).
- [API keys](../admin/api-keys.md).
- [Command reference](reference.md) lists every option.
