---
title: MCP server
description: Connect an MCP client to Trailgrep over stdio or HTTP, authenticate it with an API key, and know what the server sends back.
order: 2
---

# MCP server

The MCP server gives an AI agent a set of tools for searching logs and reading alerts,
cases and detection rules. Use it to connect a coding assistant, a chat client or your own
agent to Trailgrep. It speaks the Model Context Protocol, so a client needs no Trailgrep-specific
code.

There are two ways to connect. Both end at the same place, the `/mcp` endpoint of the API
server, and both use an API key.

| Transport | Use it when |
|---|---|
| stdio: `trailgrep mcp` | The client starts a local program and talks to it over stdin and stdout. |
| Streamable HTTP: `POST /mcp` | The client connects to a URL, for example a hosted agent. |

## Create a key for the agent

Give the agent its own API key with the built-in role `agent`. The role has `query:run`,
`indexes:read`, `alerts:read`, `rules:read`, `rules:write` and `agents:use`. The endpoint
needs `agents:use`; each tool then needs its own permission, listed on the
[Tools](tools.md) page. See [API keys](../admin/api-keys.md) for how to create a key and
[Roles and permissions](../admin/roles-and-permissions.md) for how to limit the indexes
and fields a role can read.

A key with a narrower role sees fewer tools: `tools/list` returns only the tools the key
may call. With the role `agent` a key sees 23 of the 27 tools. It can check past data
against many rules with `backtest_rules`, but it cannot open alerts from the result: that
needs `alerts:write`, which the role does not hold, and the call must ask for it with
`open_alerts: true`. The price quote, `get_price_quote`, needs `usage:read`.

## Connect over stdio

```bash
export TRAILGREP_API_URL=https://trailgrep.example.com
export TRAILGREP_API_KEY=tgk_your_key_here
trailgrep mcp
```

`trailgrep mcp` holds no data and no permissions. It reads one JSON-RPC message per line from
stdin, forwards it to `/mcp` with the key, and writes the reply to stdout. Diagnostics go
to stderr. It exits when stdin closes.

| Option | Environment variable | Default |
|---|---|---|
| `--api-url` | `TRAILGREP_API_URL` | `http://127.0.0.1:8280` |
| `--api-key` | `TRAILGREP_API_KEY` | none; the command exits with status 2 without one |
| `--http HOST:PORT` | | off; serves the same bridge on a local port instead of stdio. See [The local HTTP bridge](#the-local-http-bridge) |

A client configuration usually looks like this:

```json
{
  "mcpServers": {
    "trailgrep": {
      "command": "trailgrep",
      "args": ["mcp"],
      "env": {
        "TRAILGREP_API_URL": "https://trailgrep.example.com",
        "TRAILGREP_API_KEY": "tgk_your_key_here"
      }
    }
  }
}
```

> **Note** The line loop, cancellation and the bridge to `/mcp` are tested with in-memory
> streams and a stand-in for the HTTP call. `trailgrep mcp` was not run against a live server.
> The `--http` listener is started in the tests, on a free port of `127.0.0.1`, with the
> same stand-in behind it. The client configuration above follows the common layout; check
> your client's documentation for the exact file.

### The local HTTP bridge

`trailgrep mcp --http 127.0.0.1:8281` serves the bridge on a local port, for a client that
only speaks streamable HTTP. A request that brings its own `Authorization` header is sent
on with it. To every other request the bridge adds the API key it was started with, so
whoever the bridge answers can use that key. It therefore checks who it is talking to:

- The `Host` header must name the bridge: `127.0.0.1`, `localhost`, `[::1]` or the host
  given to `--http`, with the port it listens on. A request without `Host`, with two of
  them, with another port, or with an absolute request target that names another host is
  answered 403 and nothing is sent on. This is what stops a web page whose own name was
  pointed at your machine (DNS rebinding): its browser sends that name as `Host`.
- An `Origin` header, which a browser adds, must name one of the same hosts. `null` is
  refused. A request without `Origin`, which is what a program sends, passes.
- The address must be a loopback address (`127.0.0.1`, `[::1]`, `localhost`). With any
  other address, `0.0.0.0` for example, the command exits with status 2 and says why:
  the bridge would add your key for everyone who can reach that address.

| Environment variable | Default | Meaning |
|---|---|---|
| `TRAILGREP_MCP_ALLOWED_HOSTS` | none | More names the bridge answers to, comma-separated: `host` (with the bridge's port) or `host:port`, written as the `Host` header writes them. For a bridge behind a port forward or with a name of its own. |
| `TRAILGREP_MCP_HTTP_FROM_ANYWHERE` | off | `true` lets `--http` listen on an address that is not loopback. Everyone who can reach it can then use the key the bridge was started with. Other machines call it by a name that must be in `TRAILGREP_MCP_ALLOWED_HOSTS`. |

## Connect over HTTP

Send one JSON-RPC message per `POST /mcp`. The reply is one JSON object.

```text
POST /mcp
Authorization: Bearer tgk_your_key_here
Content-Type: application/json
Accept: application/json, text/event-stream
MCP-Protocol-Version: 2026-07-28
Mcp-Method: tools/call
Mcp-Name: count_by
```

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": {
    "name": "count_by",
    "arguments": {
      "filter": "eventName=CreateAccessKey",
      "field": "ecs.user.name",
      "start": "-24h"
    },
    "_meta": {
      "io.modelcontextprotocol/protocolVersion": "2026-07-28",
      "io.modelcontextprotocol/clientInfo": {"name": "test-client", "version": "1.0.0"},
      "io.modelcontextprotocol/clientCapabilities": {}
    }
  }
}
```

The reply carries the result twice: as text for clients that read `content`, and as an
object in `structuredContent`.

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": {
    "content": [{"type": "text", "text": "{\"field\":\"ecs.user.name\", ...}"}],
    "structuredContent": {
      "field": "ecs.user.name",
      "range": {"start": "2026-12-23T10:00:00Z", "end": "2026-12-24T10:00:00Z"},
      "events": 10,
      "events_with_field": 10,
      "distinct_values": 2,
      "values": [["alice", 5], ["bob", 5]]
    },
    "isError": false,
    "resultType": "complete"
  }
}
```

The `text` value is shortened here; it holds the same object as `structuredContent`.

> **Note** This exchange is from a test that calls the route handler directly. No test
> opens a socket.

### Status codes

| Status | When |
|---|---|
| 200 | A JSON-RPC response. A tool that fails still answers 200, with `isError: true`. |
| 202 | The message was a notification. No body. |
| 400 | Not JSON, not a JSON-RPC message, a missing `_meta` field, an unsupported protocol version, or a header that disagrees with the body. |
| 401 | No API key, or a key that is not valid. |
| 403 | The key lacks `agents:use`, the caller is a browser session, or the `Origin` header names a site that is not allowed. |
| 404 | The method does not exist. |
| 405 | `GET` or `DELETE`. There is no stream to open and no session to end. |

### Headers

For a request that carries `_meta`, the headers `MCP-Protocol-Version` and `Mcp-Method`
must equal the body. `tools/call`, `prompts/get` and `resources/read` also need `Mcp-Name`
with the tool name, prompt name or resource URI. A mismatch is refused with error
`-32020`.

A browser page may call `/mcp` only from the server's own origin or one you list in
`TRAILGREP_MCP_ALLOWED_ORIGINS` (comma-separated). A request without an `Origin` header, which
is what a program sends, is not affected.

## Protocol versions

The server implements revision `2026-07-28`, which has no handshake and no session: every
request states its protocol version in `_meta`. It also serves clients written for
`2025-11-25`, `2025-06-18`, `2025-03-26` and `2024-11-05`, which start with `initialize`.

| Method | What it does |
|---|---|
| `server/discover` | Versions, capabilities and the server's instructions (current revision). |
| `initialize`, `notifications/initialized` | The handshake of earlier revisions. |
| `ping` | Answers with an empty result. |
| `tools/list`, `tools/call` | The [tools](tools.md). |
| `resources/list`, `resources/read` | Documentation and skills as text. |
| `prompts/list`, `prompts/get` | Each [skill](skills.md) as a prompt. |
| `notifications/cancelled` | Stops a request of the same key that is still running. |

## Resources and prompts

| URI | Content |
|---|---|
| `trailgrep://docs/language` | The query language on one page. |
| `trailgrep://docs/syntax`, `trailgrep://docs/stages`, `trailgrep://docs/examples`, `trailgrep://docs/mistakes` | One section each. |
| `trailgrep://skills/<name>` | One skill file, for example `trailgrep://skills/triage-alert`. |

Each skill is also a prompt with one optional argument, `input`: the alert id, user,
address, rule id or question to work on.

## Errors

A protocol error is a JSON-RPC error:

| Code | Meaning |
|---|---|
| `-32700` | The body is not JSON. |
| `-32600` | Not a valid JSON-RPC request. |
| `-32601` | Unknown method. |
| `-32602` | Invalid parameters, an unknown tool or an unknown prompt. |
| `-32603` | A fault in the server. The message does not include internal detail. |
| `-32020` | A header disagrees with the body. |
| `-32022` | The protocol version is not supported. The error lists the supported ones. |

A tool that cannot do what was asked is not a protocol error. It returns a result with
`isError: true` and an object that says how to fix the call:

```json
{
  "error": "The query does not parse: expected `)` to close `count(`, found `ecs.source.ip`",
  "code": "invalid_query",
  "position": 41,
  "near": "onsoleLogin | stats count( by ecs.source.ip\n                              ^",
  "hint": "Fix the query at the marked position and call the tool again. get_docs(section=\"syntax\") has the grammar and get_docs(section=\"mistakes\") the common errors. The time range goes in start and end, not in the query."
}
```

## Audit and usage

Every `tools/call` writes one audit entry with the action `mcp.tool.<name>`, the key, the
arguments, the queries the tool ran and the outcome (`success`, `failure` or `denied`).
Queries run through MCP are recorded with the source `mcp`, so the usage records tell them
apart from queries a person ran. See [the audit log](../admin/audit.md).

Every tool runs with the data scope of the key that called it. There is no wider scope
for agents. See [Data scope](../admin/data-scope.md).

Three tools are built on routes of the API: `backtest_rules` and `get_backtest` on the
check of past data, `get_price_quote` on the usage quote. The server runs the route as
the key, so the route's own permission and the key's data scope apply, and the answer is
the one the API gives. Alerts that `backtest_rules` opens are also recorded as
`alert.backfill`, with the key and the check's id.

## Limits

- The HTTP transport never streams. A reply is one JSON object, and a long query holds the
  request open until it finishes.
- There is no server-to-client request: no sampling, no elicitation, no roots.
- `resources/subscribe` and list-changed notifications are not implemented.
- Query results are kept for `fetch_results` for 30 minutes, in the memory of the API
  server process. After a restart, run the query again.
