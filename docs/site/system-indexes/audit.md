---
title: The _audit index
description: Find who ran which query, who changed what and what was refused, using the fields of the _audit index.
order: 10
---

# The `_audit` index

`_audit` holds one event for every change to the workspace, every sign-in, every refused
request and every query that was run. Use it to answer "who looked at this data?" and
"who changed this rule?", and to give an auditor a record that users cannot edit.

Reading it needs the `audit:read` permission. The [Audit log](../admin/audit.md) page
lists the actions that are recorded and how secrets are kept out of them. This page is
the reference for the fields.

## The shortest example

Who ran which queries, and how much did each one read?

```query
_index=_audit action=query.run | table _time, actor.name, source, query.text, query.rows, query.bytes_scanned, query.duration_ms
```

On a test workspace this returned:

```text
_time                 actor.name    source  query.text                                                  query.rows  query.bytes_scanned  query.duration_ms
2026-12-24T10:02:00Z  triage-agent  mcp     errorCode=AccessDenied | stats count() by userIdentity.arn  20          910000               41
2026-12-24T10:01:00Z  ana           app     _type=aws:cloudtrail | count                                1           52000                14
```

> **Note** This query and the others on this page were run against the in-memory test
> engine, with the index addressed by its engine name `audit`, on events a test wrote with
> every query field filled in. [Limits](#limits) says which of these fields the server
> filled in a run of its own.

## What an event looks like

```json
{
  "_time": "2026-12-24T10:05:00Z",
  "_type": "trailgrep:audit",
  "_id": "2b84267b1fa84763",
  "event_id": "aud_example",
  "actor": {
    "id": "usr_example",
    "type": "user",
    "name": "ana",
    "ip": "198.51.100.7",
    "session": "ses_example"
  },
  "action": "query.run",
  "outcome": "success",
  "request_id": "req_example",
  "source": "app",
  "query": {
    "text": "_type=aws:cloudtrail | count",
    "start": "2026-12-24T09:05:00Z",
    "end": "2026-12-24T10:05:00Z",
    "indexes": ["main"],
    "rows": 1,
    "bytes_scanned": 52000,
    "duration_ms": 14
  }
}
```

## Fields

| Field | Meaning |
|---|---|
| `_time` | When it happened, in UTC |
| `_type` | Always `trailgrep:audit` |
| `_id` | Derived from `event_id`. The same event always has the same `_id` |
| `event_id` | The ID of the audit event, such as `aud_...` |
| `actor.id` | Who did it: a user ID, an API key ID, or `system` |
| `actor.type` | `user`, `api_key`, `scim`, `sso`, `system` or `anonymous` |
| `actor.name` | The user name or key name, when known |
| `actor.ip` | The address the request came from, when known |
| `actor.session` | The browser session, when the request came from the web app |
| `actor.user_id` | The user behind an API key or a session, when known |
| `action` | What was done, as `<noun>.<verb>`: `rule.update`, `query.run`, `auth.login`, `access.denied` |
| `target.kind`, `target.id`, `target.name` | What it was done to. Absent when the action has no target |
| `outcome` | `success`, `failure` or `denied` |
| `request_id` | The ID of the request that caused the event. For an API call it is the `X-Request-Id` header of the response, so one call and its events can be matched. Work the server does on its own, such as a scheduled job, gets an ID of its own |
| `source` | Where the request came from: `api` (an API key), `app` (the web app), `cli` (the `trailgrep` command), `mcp` (an AI agent) or `system` (the scheduler and the server's own work). A few routes set a finer word, such as `agent` or `report` |
| `changed` | For an update, the paths of the fields that changed |
| `before`, `after` | For a change to a stored record, the record before and after, with secrets shown as `********` |
| `detail` | Anything else about the event, such as the missing permission of a refusal |

### Fields of a query event

An event for a query that was run has a `query` object:

| Field | Meaning |
|---|---|
| `query.text` | The query as it was sent, up to 20,000 characters |
| `query.start`, `query.end` | The time range that was searched |
| `query.indexes` | The indexes that were read |
| `query.rows` | The number of rows or events returned |
| `query.bytes_scanned` | The bytes read to answer it. When the engine does not report bytes, the server estimates them as the events read times the mean event size of the indexes read, and sets `detail.bytes_scanned_estimated` to `true` |
| `query.duration_ms` | How long it took, in milliseconds |
| `detail.matched`, `detail.scanned`, `detail.partial` | The same figures as `meta` in the answer to the query: events that matched, events read after the engine, and whether the read was stopped early. `detail.matched` is `null` for a query whose `head` stopped the read before the events were counted; `detail.at_least`, which is present only then, is how many had matched |

A field is left out when its value is not known.

## Useful queries

Queries and bytes scanned per person:

```query
_index=_audit action=query.run | stats count() as queries, sum(query.bytes_scanned) as bytes by actor.name | sort -bytes
```

Everything an AI agent did through the MCP server:

```query
_index=_audit source=mcp | stats count() by actor.name, action
```

What was refused, to whom, and for which permission:

```query
_index=_audit outcome=denied | stats count() by actor.name, action, detail.permission
```

Every change to detection rules:

```query
_index=_audit action=rule.* | table _time, actor.name, action, target.id, changed
```

Everything done from one address:

```query
_index=_audit actor.ip=198.51.100.7 | table _time, action, outcome
```

## Events that were lost

Trailgrep reports its own losses here. If events for a built-in index were dropped because
the search engine was unreachable for too long, or the search engine refused them, an
event with the action `sysindex.drop` is written when the engine accepts writes again.

```query
_index=_audit action=sysindex.drop | table _time, target.id, detail.dropped, detail.rejected, detail.oldest, detail.newest
```

| Field | Meaning |
|---|---|
| `target.id` | The index that lost events: `_audit`, `_usage` or `_detections` |
| `detail.dropped` | Events dropped because the buffer was full |
| `detail.rejected` | Events the search engine refused |
| `detail.oldest`, `detail.newest` | The time span of the dropped events |

No result from this query means nothing was reported lost. While the search engine is
down, the server log says that writes are failing. The numbers are logged when the
`sysindex.drop` event is written.

## Limits

- A change and its audit event are saved together in the metadata store, so a change
  cannot happen without its event. The copy into `_audit` follows within about 5 seconds.
- Events that do not come from a record change (queries, sign-ins sent by the server) are
  buffered in memory before they are written. See the limits on the
  [Built-in indexes](index.md) page.
- `before` and `after` are replaced by `{...}` when the event would be larger than 256 KB.
- **What the server filled in a run.** In a run of the server in one process, a
  `query.run` event had `request_id`, `source`, `actor`, `query.text`, `query.start`,
  `query.indexes`, `query.rows` and `query.duration_ms`, and `detail.matched`,
  `detail.scanned` and `detail.partial`. `query.end` was absent because the request gave
  no end. `query.bytes_scanned` was absent because the in-memory test engine reports no
  index size, so there was nothing to estimate from. It has not been checked on a
  Quickwit node.
- The event shape and the buffering are covered by unit tests. Nothing on this page was
  run against a Quickwit node.
