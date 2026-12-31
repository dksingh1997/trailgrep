---
title: Idempotency and safe retries
description: Repeat a Trailgrep API call safely after a timeout, with the Idempotency-Key header on a POST and with names and versions on everything else.
order: 50
---

# Idempotency and safe retries

A call is idempotent when sending it twice has the same effect as sending it once.
That matters when a call times out and you do not know whether it arrived. Trailgrep
gives you two tools. A `POST` may carry an `Idempotency-Key` header: the server keeps
the first answer for 24 hours and returns it to a repeat, without doing the work again.
And most other calls are safe to repeat because of how the resource is named or
versioned. This page describes the header, then sorts the calls into those that are
safe, those that refuse a repeat, and those that need the header.

## The shortest example

A role is created with `POST /v1/roles` and the header
`Idempotency-Key: 7f3a2c1e-role-night-shift`. The first call answers 201. The same
call sent again with the same key answers 201 with the same body and one more header:

```text
Location: /v1/roles/night-shift
Idempotent-Replayed: true
```

One role exists, and one `role.create` event is in the audit log. The same key with
another body is refused with status 409:

```json
{
  "error": {
    "code": "idempotency_key_reused",
    "message": "This Idempotency-Key was already used for a different request (another path or body). Use a new key for a new request, and the same key only to repeat the same request."
  }
}
```

These are answers of the server code, run in one process without a network socket.

## The Idempotency-Key header

Send a key of your own choice with a `POST`. A random UUID is a good key.

| Rule | Detail |
|---|---|
| Which calls | `POST` with a valid API key or session. Other methods ignore the header |
| What "the same request" means | The same method, path, query string and body, byte for byte. `{}` and `{ }` are two requests |
| Who a key belongs to | The caller: one API key, or one user in the web app. Two callers may use the same key text |
| What is kept | The first answer, when its status is 2xx, for 24 hours |
| A repeat within 24 hours | Gets the first answer back with `Idempotent-Replayed: true`. The handler does not run and nothing is written |
| A repeat after your data scope changed | 409 `idempotency_access_changed`. The first answer was made under the indexes, filters and hidden fields your roles had then, and it can hold events (a dashboard that was run), so it is not shown again. The call is not run a second time either: look up what it made, or send it again with a new key. When your scope is again what it was, the repeat gets the first answer |
| The same key with another path or body | 409 `idempotency_key_reused` |
| A repeat while the first is still running | 409 `idempotency_in_progress` with `Retry-After: 1` |
| A failed first call | Nothing is kept. Send it again with the same key |
| The key itself | 1 to 255 printable characters without spaces; otherwise 400 `invalid_idempotency_key` |

What the header does not cover:

- **Read-only `POST` calls ignore it**: `POST /v1/query`, the MCP endpoint, and calls
  whose path ends in `/validate`, `/test`, `/preview` or `/discover`. They change
  nothing, so repeating them is safe anyway.
- **The push and HEC endpoints ignore it.** They are called with a push token, not
  with an API key. See "Events are different" below.
- **An answer that is streamed, or larger than 1 MiB, is not kept.** A repeat then
  runs the call again. Exports are streamed.
- **A restart forgets every key.** The answers are kept in memory only, because an
  answer can hold a secret that is shown once, such as a new API key. After a restart
  a repeat runs the call again.
- The server keeps at most 10,000 answers and 64 MiB of them; beyond that the oldest
  are forgotten first.

So use the header on every create, and still handle a 409 `duplicate` or a second
record after a restart or after 24 hours.

## Safe to repeat

| Call | Why |
|---|---|
| Every `GET` | Reads change nothing |
| `PUT` and `PATCH` with the same body | The record ends in the same state. Its `version` goes up by one for each call |
| `DELETE` | The second call answers 404 `not_found`; the record is gone either way |
| `POST /v1/rules/sync` | The result is the state of the archive. A second sync of the same archive changes nothing. See [Detection as code](../detections/detection-as-code.md) |
| `POST /v1/rules/{id}/promote`, pause and resume of a connection | They set a state; setting it again changes nothing |
| `POST /v1/dashboards/{id}/run`, `POST /v1/query`, previews, tests, backtests | They read and compute; they store nothing |
| `PATCH /v1/alerts/{id}` and `PATCH /v1/alerts` | Setting the same status, assignee or resolution again changes nothing. A `note` is the exception: it is added each time |

## Refused when repeated

These calls create something that has a unique name or of which only one may exist.
A repeat without an `Idempotency-Key` answers 409, which tells you the first call
arrived. Creating a role twice without the header:

```json
{
  "error": {
    "code": "duplicate",
    "message": "a role with id 'night-shift' already exists",
    "field": "id"
  }
}
```

| Call | The repeat answers |
|---|---|
| `POST /v1/rules` | 409 `duplicate`: the rule id exists |
| `POST /v1/indexes` | 409 `index_exists` |
| `POST /v1/storage-accounts` | 409 `conflict` with `field` set to `name`: the name is taken |
| `POST /v1/users` | 409 `duplicate`: the user name is taken |
| `POST /v1/connections`, `/v1/index-rules`, `/v1/collect-rules`, `/v1/lookup-tables`, `/v1/reports`, `/v1/playbooks` | 409, `duplicate` or `conflict`: these records have unique names too |
| `POST /v1/backfills` | 409 `conflict` with `backfill_id`, while a backfill of that index rule is pending or running |
| `POST /v1/dashboards/builtin/{name}/install` | 409 `conflict` with the id of the installed copy |
| `POST /v1/cases/{id}/alerts` | 409 `conflict` when the alert is already in another case |

```json
{
  "error": {
    "code": "conflict",
    "message": "A backfill of this index rule is already pending (bf_01ma9n7nqrn8ev9gjnjq6kasjw). Wait for it, or cancel it with DELETE /v1/backfills/bf_01ma9n7nqrn8ev9gjnjq6kasjw.",
    "backfill_id": "bf_01ma9n7nqrn8ev9gjnjq6kasjw"
  }
}
```

## Not safe to repeat without a key

These calls create a new record with a new id each time. Names are not unique for
them, so a blind retry without an `Idempotency-Key` makes a second copy. Two saved
queries with the same name were created by two identical calls in a run against the
server code.

| Call | A retry without a key makes |
|---|---|
| `POST /v1/saved-queries` | A second saved query with the same name |
| `POST /v1/dashboards`, `/clone`, `/import` | A second dashboard |
| `POST /v1/cases`, and notes, tasks and pins on a case | A second case, note, task or pin |
| `POST /v1/api-keys`, `POST /v1/scim-tokens` | A second key or token. The first one's secret is lost if you did not receive the answer; revoke it |
| `POST /v1/rules/{id}/exceptions` | A second exception with the same filter |
| `POST /v1/query/jobs` | A second job, which counts toward the limit of 10 |
| `POST /v1/agent/ask`, `POST /v1/agent/triage/{alert_id}` | A second run of the AI analyst |
| Push and HEC endpoints | The events a second time, with or without a key. See below |

Send an `Idempotency-Key` with each of these calls, except the push and HEC endpoints,
which ignore it. When you cannot, or when more than 24 hours or a restart of the server
lie between the two attempts, look before you repeat:

1. After a timeout, list the resource with a filter that would find your record, for
   example `GET /v1/cases?q=` with the title, or `GET /v1/api-keys` and look for the
   name.
2. Create again only when it is not there.

For automation that creates such records regularly, put a marker of your own in the
name or in a tag (a ticket number, a run id) and search for it.

## Concurrent changes

Every stored record has a `version` that goes up by one with each change. Send the
version you read along with a `PUT`, and the server refuses the change if someone else
got there first:

```json
{
  "error": {
    "code": "version_conflict",
    "message": "saved_query sq_01ma9n7nqrzmbgw53n440x7pew was changed by someone else: you sent version 1, the current version is 2; read it again and retry",
    "expected": 1,
    "actual": 2
  }
}
```

On a `version_conflict`: read the record again, apply your change to the new state,
and send it with the new version. Without `version` in the body the change is applied
to whatever is there, and the last writer wins.

This also makes a retried change detectable: if your first `PUT` arrived, the retry
with the old version is refused, and the record you read back already has your change.

Settings follow the same rule. `GET /v1/settings/{name}` gives the `version`, and
`PUT /v1/settings/{name}` with `{"value": ..., "version": N}` is stored only while the
setting is still at version `N`. A setting is one value for everything it configures
(`auth` is the whole sign-in policy), so send the version whenever you change one field
of a value you read: otherwise your copy writes over a field someone else changed in
between. A setting that was deleted since you read it also answers `version_conflict`,
and is not created again from the old copy. A setting that is not stored yet (`GET`
answers 404) is at version 0: `{"value": ..., "version": 0}` stores the first value
only while there is still none. `GET /v1/alerts/sla` and `PUT /v1/alerts/sla`, which
read and write the setting `alert_sla`, hand out and take the same version. So do
`GET` and `PUT /v1/usage/budget` (the ingest budget, which `PUT` replaces as a whole)
and `GET` and `PUT /v1/playbooks/settings` (the off switch for response actions and
the approval expiry): their answers carry `version`, 0 while nothing was ever saved.

## Events are different

Ingestion has its own rules, because there a duplicate is an event that is indexed and
counted twice.

| Path | A repeat |
|---|---|
| Files in object storage | Ingested once. Trailgrep records every finished file and where a partly read file stopped |
| Backfill | Skips files that are done |
| API pull collectors | Continue from a stored cursor |
| HTTP push and HEC | **Not protected.** A batch sent twice is indexed twice. There is no acknowledgment channel for HEC |

A sender that retries on timeout will now and then deliver a batch twice. Remove
repeats at query time with `dedup` where it matters. The whole picture is in
[Replay and exactly-once behavior](../ingestion/replay.md).

Detections are protected on their own: a detection's id is derived from the rule, the
group and the evaluation time, so evaluating a window twice does not raise a second
alert. See [Deduplication and alert grouping](../detections/deduplication.md).

## Outgoing calls do carry a key

When Trailgrep delivers an alert to a destination, the delivery has an idempotency key
that stays the same across its retries. Webhook destinations receive it in the
`Idempotency-Key` header, so your receiver can drop a repeat. See
[Alert destinations](../detections/sinks.md).

## Limits

- **The kept answers are in the memory of one server process.** A restart forgets
  them, and two servers behind one load balancer do not share them.
- **`Idempotency-Key` works on `POST` only**, and not on the push and HEC endpoints.
- The header examples on this page were run in one process with a test clock: a
  create, its replay, a reused key and a malformed key. The 409
  `idempotency_in_progress` answer is covered by a unit test and was not produced for
  this page. Nor was the 409 `idempotency_access_changed` answer: a test runs a
  dashboard, takes an index away from the caller's role and repeats the call.
- **The scope check compares your data scope, not each record.** A repeat is refused
  after the indexes, filters or hidden fields of your roles changed. A change to one
  record, such as a dashboard that is no longer shared with you, does not stop the
  repeat of an answer you were given before.
- No transaction spans several calls. A script that creates a storage account, an
  index rule and a backfill can stop halfway; make each step check what exists.
  `POST /v1/connections` does those steps as one call.
- `version` protects a `PUT` of one record. It does not protect a decision that
  depends on several records.
- The tables above were built from the store's uniqueness rules and from runs against
  the server code. Repeated in a run: creating a rule, an index, a storage account, a
  user, a saved query and a backfill; a `PUT` and a `DELETE` of a saved query;
  promoting a rule; and a note on an alert. The other rows follow from the uniqueness
  rules and were not each repeated.
