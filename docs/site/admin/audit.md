---
title: Audit log
description: See who changed what, who signed in, and what was refused, and query the audit log like any other index.
order: 8
---

# Audit log

The audit log records every change to the workspace, every sign-in and every refused
request, with who did it and when. Use it to answer "who changed this rule?", to review
administrator activity, and to show an auditor that access is controlled. You query it
with the same language as your logs, in the built-in `_audit` index.

Reading the audit log needs the `audit:read` permission. Of the built-in roles, `admin`
and `detection_engineer` have it.

## The shortest example

Who was refused, and for which permission?

```query
_index=_audit action=access.denied | stats count() by actor.name, detail.permission | sort -count
```

`GET /v1/audit?start=&end=&actor=&action=` is a convenience read of the same data.

> **Note** The queries on this page were checked by the query parser. They were not run
> against a live `_audit` index while writing this page, because that needs the server
> and the search engine running.

## What is recorded

| Event | Action | Outcome |
|---|---|---|
| A record is created, changed or deleted | `<kind>.create`, `<kind>.update`, `<kind>.delete`, for example `rule.update`, `role.create`, `api_key.delete` | `success` |
| A password sign-in | `auth.login` | `success` or `failure` |
| A single sign-on sign-in | `auth.login` with `detail.via` set to `sso` | `success` |
| A single sign-on attempt that fails | `auth.sso` | `failure` |
| An account locks after repeated failures | `auth.lockout` | `failure` |
| An administrator unlocks an account | `auth.unlock` | `success` |
| An API key is refused | `auth.api_key` | `failure` |
| A SCIM token is refused | `auth.scim` | `failure` |
| A permission check fails, or a CSRF token is missing | `access.denied` | `denied` |
| A session starts or ends | `session.create`, `session.delete` | `success` |
| A user or an administrator ends a session | `session.revoke` | `success` |
| A user changes their password | `auth.password_change` | `success` or `failure` |
| Two-step sign-in is turned on, turned off, or reset by an administrator | `mfa.enroll`, `mfa.disable`, `mfa.reset` | `success` |
| A wrong code at the second step | `auth.mfa` | `failure` |
| A recovery code is used, or the codes are replaced | `mfa.recovery_code_used`, `mfa.recovery_codes` | `success` |
| An API key is made for another person | `api_key.create_for_other`, next to the `api_key.create` event | `success` |
| A caller goes over the rate limit, once per caller and minute | `rate_limit.exceeded` | `denied` |
| The secret encryption key is rotated | `secrets.rotate` | `success` |
| The data directory is restored from a backup | `workspace.restored`, once per restore. `detail` holds the name of the backup and when it was made (`backup`, `backup_made_at`), who ran the command (`by`), what was done with keys, users and roles (`mode`, `credentials_as_of_backup`, `carried_over` or `brought_back`, `counts`) and `sessions_ended`. The actor is `restore`, of the type `system` | `success` |
| A restore takes away what was taken away since the backup | The event of the change itself (`api_key.delete`, `user.delete`, `user.update`, `role.update`, `session.delete` and so on) with the actor `restore` and the reason in `detail`; `mfa.kept` when an authenticator that was set up since the backup stays | `success` |
| An administrator acknowledges the keys, users and roles a restore gave back | `workspace.restore_acknowledged` | `success` |

Other parts of Trailgrep add their own events, such as queries that were run. Those are
described with the built-in indexes. An event for a request that the server answered
also carries `request_id` and `source`. [The audit index](../system-indexes/audit.md)
lists both.

A change and its audit event are written in one database transaction. Either both exist
or neither does. There is no way to change a record through the store without leaving an
event.

## What an event looks like

This is the event for the role created on the
[Roles and permissions](roles-and-permissions.md) page, as the store wrote it:

```json
{
  "event_id": "aud_01majetabpq92v6t11fqja5gcg",
  "_time": "2026-12-23T22:02:15.798660Z",
  "_type": "trailgrep:audit",
  "actor": {
    "id": "usr_01majet9tvzphep1rqvzc6z0a6",
    "type": "user",
    "name": "alice@example.com",
    "via": "password",
    "user_id": "usr_01majet9tvzphep1rqvzc6z0a6",
    "session_id": "ses_01majeta01gkvtjce3a5s9rp43"
  },
  "action": "role.create",
  "outcome": "success",
  "resource": {
    "kind": "roles",
    "id": "emea-analyst",
    "name": "emea-analyst"
  },
  "after": {
    "name": "emea-analyst",
    "description": "Analysts for the EU accounts",
    "permissions": ["query:run", "indexes:read", "alerts:read"],
    "indexes": ["prod-*"],
    "restriction_filter": "cloud.region:eu-*",
    "masked_fields": ["user.email", "**.password"]
  }
}
```

| Field | Meaning |
|---|---|
| `event_id` | Stable ID of the event. The same event is never indexed twice |
| `_time` | When it happened, in UTC |
| `actor` | Who did it: `id`, `type` (`user`, `api_key`, `scim`, `sso`, `system` or `anonymous`), and when known `name`, `ip`, `via`, `user_id`, `key_id`, `session_id` |
| `action` | What was done |
| `outcome` | `success`, `failure` or `denied` |
| `resource` | What it was done to: `kind`, `id` and `name`. In the `_audit` index this object is named `target` |
| `before`, `after` | The record before and after a change. For an alert and a case, see below |
| `changed` | The paths of the fields that changed, for updates |
| `detail` | Anything else, such as the reason for a failure or the permission that was missing |

An update shows both sides and names what changed. A refusal looks like this:

```json
{
  "action": "access.denied",
  "outcome": "denied",
  "detail": {
    "permission": "rules:write",
    "reason": "missing permission rules:write"
  }
}
```

### Alerts and cases: no copy of an event

An alert is made from events: it holds sample events and text the rule wrote from them.
The audit log is read with `audit:read`, also by people whose
[data scope](data-scope.md) hides the index those events are in. So the audit event of
an alert carries only what people and the rule say about it:

- `resource.name` is the name of the rule, not the title of the alert.
- `before` and `after` hold `rule_id`, `rule_name`, `severity`, `status`, `assignee`,
  `resolution`, `case_id`, `detection_id` and the times and names of who acknowledged,
  closed, resolved or reopened it. The title, the group values, the summary fields, the
  sample events, the runbook link and the notes are left out.
- `changed` still lists every path that changed, `notes` and `samples` included.

The audit event of a case leaves out `pins`, which hold whole events. `changed` says
that a pin was added or removed.

Audit events written by an earlier version still hold the title and the sample events
of alerts. They are not rewritten: the ones that were moved stay in `_audit` until its
retention removes them, and the ones that still wait in the outbox are moved there as
they are. If a role with `audit:read` has a limited data scope, take `audit:read` from
it until then.

### Secrets never appear

- Secret fields are shown as `********` in `before` and `after`. When a secret changes,
  its path is listed in `changed`, so you can see that it changed but not to what.
- Password hashes, API key hashes and token hashes are left out entirely.
- In `detail`, any field whose name looks like a secret is replaced by `********`.
- Long text is cut at 500 characters.

A failed password sign-in records the user name that was typed. People sometimes type a
password into the user name box, so treat the audit log as sensitive.

## Useful queries

Failed sign-ins by user name:

```query
_index=_audit action=auth.login outcome=failure | stats count() by detail.username | sort -count | head 20
```

Every change to roles:

```query
_index=_audit action=role.* | table _time, actor.name, action, target.id, changed
```

Users whose roles changed:

```query
_index=_audit target.kind=users changed=roles | table _time, actor.name, target.name
```

API keys that were created, and for whom:

```query
_index=_audit action=api_key.create | table _time, actor.name, after.name, after.user_id, after.expires_at
```

Everything your identity provider did through SCIM:

```query
_index=_audit actor.type=scim | table _time, action, target.name, changed
```

Why single sign-on attempts failed:

```query
_index=_audit action=auth.sso outcome=failure | stats count() by detail.reason
```

Account lockouts per hour:

```query
_index=_audit action=auth.lockout | timechart span=1h count()
```

You can also write detection rules on `_audit`, for example to alert when someone gains
the `admin` role.

## How events reach the index

The store writes each event to an outbox table in the metadata database. A background
task moves events from the outbox to the `_audit` index:

```python
events = store.drain_audit(500)                 # oldest first; nothing is removed yet
# ... index the events ...
store.ack_audit([event["id"] for event in events])
```

- Delivery is at least once. If indexing fails, or the process stops between the two
  calls, the events stay in the outbox and are drained again. The `event_id` lets the
  indexer drop a repeat.
- The server's own background task does drop it. Before the built-in search engine
  makes a batch part of `_audit`, the task writes the request down in the metadata
  store, and it asks the engine about every such request before it sends anything. So
  an event is in `_audit` once, also after a stop, a kill, or when a second server
  takes the work over. [System indexes](../system-indexes/index.md#limits) says what
  holds with another engine.
- `store.audit_backlog()` returns the number of events waiting. A number that keeps
  growing means the background task is not running.
- Until an event is indexed, it exists only in `trailgrep.db`.

### Reading events that still wait

`GET /v1/audit` reads both places: the events that still wait in the outbox and the
`_audit` index. It starts with the newest event, so a change made a second ago is on the
first page whether or not it is indexed yet.

- The order is by the millisecond of an event's time and, inside one millisecond, by
  the event id, the greater first. Both are the same in the outbox and in the index, so
  an event that is indexed while you read keeps its place and a pass over the pages
  shows it once. The store makes the ids so that the events of one millisecond sort as
  their times do. The ids an earlier build gave do not: those events are listed by id
  inside their millisecond, each once all the same.
- `next` names a place in that order: a millisecond and an event id. It stays short
  whatever the log holds, also when thousands of events share one millisecond.
- `truncated` says that older events match, or may. To read everything, follow `next`
  until `truncated` is false. A page can hold no event and still have a `next`.
- A read takes the time its page needs, however many events wait: the outbox is
  indexed by the order of the log. A page of 50 took 1.4 ms with a million events
  waiting and 1.0 ms with a hundred thousand.
- One read looks at 20,000 waiting events at most. `TRAILGREP_AUDIT_OUTBOX_SCAN` changes
  that number, from 100 to 1,000,000; it is read when the server starts. When more
  events wait and the page is not full yet, `note` says so and `next` goes on where the
  look stopped. This only happens when the background task is far behind and the filters
  match few of the waiting events. The note counts the waiting events up to five times
  that number and says "more than" from there on.
- The index returns the events of one millisecond in no fixed order, so a read takes a
  millisecond from it whole. Where one search does not return all of it
  (`query_max_limit`, 10,000 events unless set), the read goes on with the same search
  from its last event, up to eight times. One millisecond that holds more indexed
  events than those searches return together (90,000 with that setting) cannot be read
  past: the answer then has `truncated` true, `next` null and a `note` that says so.
  Narrow the filters.
- An event that is in the index more than once is shown once. The index can hold a
  copy after a server was killed between storing a batch and removing it from the
  outbox; [System indexes](../system-indexes/index.md) says when. Each copy counts as
  an event of its millisecond for the limit above.
- A query of `_index=_audit` reads the index only. It shows an event once the background
  task has moved it.

The Audit log page under Settings reads this route and follows it the same way:

- It shows the newest 100 entries that match. While it has fewer, it follows `next` by
  itself, also from a page that holds no entry, for at most 40 requests.
- While the server says `truncated`, the page says that it shows a part, for example
  "The 100 newest entries are shown", and **Show older entries** reads the 100 after
  them. There is no upper limit to how far back this goes.
- When no entry was found within those requests, the page says "No entry found so far"
  and offers **Look further back**. It does not say that nothing was recorded.
- When an answer says `truncated` and carries no `next`, the page says that older
  entries are not shown and that the period or the filters must be narrowed.

## What is not recorded here

- Reads of records. Listing rules or opening a dashboard leaves no event in the store.
- The frequent, automatic updates of "last used" times on API keys, sessions and SCIM
  tokens.
- Records that are high-volume by nature and have their own index or history: detections,
  alert deliveries, query jobs and pending single sign-on attempts.
- Allowed permission checks. Only refusals are recorded.

## Protecting the audit log

- Nobody can edit or delete an audit event through the API.
- Someone with write access to the `trailgrep.db` file or to the index storage can. Limit
  that access at the operating system and the cloud account, and ship a copy of `_audit`
  to storage that the server's operators cannot change if you need tamper evidence.
- Events are not signed or chained.
- Retention follows the retention of the `_audit` index.

## Usage counters

The store also keeps daily counters that the usage pages and the `_usage` index are built
from: bytes and events collected, ingested, indexed and scanned, and queries run, by
index and by actor.

```python
store.add_usage(index="prod-aws", bytes_ingested=1048576, events_ingested=1200)
store.add_usage(actor=user.id, queries_run=1, bytes_scanned=52428800)
rows = store.usage(start="2026-12-01", end="2026-12-31", group_by=("day", "index"))
```

Reading usage needs the `usage:read` permission.
