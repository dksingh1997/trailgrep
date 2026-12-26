---
title: MCP and AI security operations
description: Connect an AI agent to Trailgrep so it can search logs, read alerts and draft detection rules with the same limits as the API key you give it.
order: 1
---

# MCP and AI security operations

Trailgrep has three pieces for AI agents. Use them when you want an agent to do the reading
part of security work: look at an alert, find what a user or an address did, write a first
draft of a detection rule.

| Piece | What it is | Page |
|---|---|---|
| MCP server | The tools an agent calls: search, alerts, cases, rules. Works with any client that speaks the Model Context Protocol. | [MCP server](mcp.md), [Tools](tools.md) |
| Skills | Ten short procedures an agent loads to do one job well with those tools. | [Skills](skills.md) |
| AI analyst | A built-in agent that triages an alert or answers a question and writes down its evidence. Off until you configure a model credential. | [AI analyst](ai-analyst.md) |

Read [Safety](safety.md) before you connect an agent to production data. It says what an
agent can and cannot do, and which of those limits a test checks.

## The shortest example

Create an API key with the built-in role `agent`, then point an MCP client at the server:

```bash
export TRAILGREP_API_URL=https://trailgrep.example.com
export TRAILGREP_API_KEY=tgk_your_key_here
trailgrep mcp
```

The agent's first call is `get_context`. It returns the indexes the key may read, real
field names, the time span of the data, the query language on one page and the ten most
common mistakes. After that, a call looks like this:

```json
{
  "name": "count_by",
  "arguments": {
    "filter": "eventName=CreateAccessKey",
    "field": "ecs.user.name",
    "start": "-24h"
  }
}
```

```json
{
  "field": "ecs.user.name",
  "range": {"start": "2026-12-23T10:00:00Z", "end": "2026-12-24T10:00:00Z"},
  "events": 10,
  "events_with_field": 10,
  "distinct_values": 2,
  "values": [["alice", 5], ["bob", 5]]
}
```

The filter is a normal query:

```query
eventName=CreateAccessKey
```

> **Note** The request and the result above come from the test suite, which runs the tools
> against an in-memory engine with invented events. The `trailgrep mcp` command was tested
> with in-memory streams and a stand-in for the HTTP call, not against a running server.

## What an agent can do

- **Read** what the API key's roles allow: the same indexes, the same row filter, the
  same masked fields as a person with those roles. See
  [Data scope](../admin/data-scope.md).
- **Propose** a detection rule. The rule is saved in status `staging`, which never raises
  an alert that pages anyone. A person promotes it.
- **Add a note** to a case, if the key has the permission `cases:write`. The built-in role
  `agent` does not.

An agent cannot close an alert, change a rule that is active, delete anything, or read an
index its role hides. Every tool call is written to the audit log with the key that made
it.

## What works without a model

The MCP server, the tools and the skills need no model credential and call no model. They
serve whatever agent you connect. Only the [AI analyst](ai-analyst.md) calls a model, and
only after you configure a credential for it.
