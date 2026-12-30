---
title: Tuning and exceptions
description: Reduce false positives with exceptions that carry a reason and an expiry, and use the noise report to find the rules that need work.
order: 25
---

# Tuning and exceptions

A rule that is right in general is still wrong for your backup job, your scanner and
your one administrator who works at night. Tuning is how a rule learns those. In Trailgrep
you tune a rule without editing it: an exception takes matches away, says why, and can
expire.

## The shortest example

```bash
curl -X POST http://127.0.0.1:8280/v1/rules/docs.okta.failed-sign-ins-by-address/exceptions \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"filter": "client.ipAddress=203.0.113.80", "reason": "Office load test", "expires_at": "2027-01-31T00:00:00Z"}'
```

The answer, from the server code:

```json
{
  "id": "exc_01ma9n7nqrgtftc2h1z1hmch4m",
  "rule_id": "docs.okta.failed-sign-ins-by-address",
  "filter": "client.ipAddress=203.0.113.80",
  "reason": "Office load test",
  "author": "root2",
  "created_at": "2026-12-20T12:01:15.000000Z",
  "expires_at": "2027-01-31T00:00:00.000Z",
  "enabled": true
}
```

A backtest of the rule over the hour in which that address had fired then reported no
alert, with the note `1 exception(s) of this rule were applied.`

## What an exception is

| Field | Required | Meaning |
|---|---|---|
| `filter` | yes | A filter in the [query language](../query/search.md). Events and result rows that match it are taken away from the rule |
| `reason` | yes | Why these matches are expected. Refused when empty |
| `expires_at` | no | A time after which the exception stops applying |
| `author` | set by the server | Who created it |

`GET /v1/rules/{id}/exceptions` lists a rule's exceptions and
`DELETE /v1/rules/{id}/exceptions/{eid}` removes one. Creating and deleting an exception
is written to the audit log (`rule_exception.create` with the filter, the reason, the
expiry and the rule's status; `rule_exception.delete`).

### Who may add one

An exception on an active rule takes alerts away, exactly as muting the rule does, so it
needs the same permission as a mute:

| The rule is | Add an exception | Remove an exception |
| --- | --- | --- |
| `active` | `rules:write` and `rules:promote` | `rules:write` |
| `staging` or `paused` | `rules:write` | `rules:write` |

Without `rules:promote` the request on an active rule is refused with 403:

```json
{
  "error": {
    "code": "forbidden",
    "message": "An exception on an active rule silences alerts, so it needs the permission rules:promote. Ask someone who has it, or add the exception while the rule is in staging.",
    "needs": ["rules:promote"]
  }
}
```

Exceptions added while a rule is in staging stay when it is promoted. Whoever promotes
the rule should read `GET /v1/rules/{id}/exceptions` first: from that moment they decide
what the active rule does not alert on.

### Where an exception applies

An exception works in two places, so that it does what you mean whichever field you
name:

1. **On events.** The filter is taken away from the rule's own filter. An event that
   matches the exception never reaches the rule's counting.
2. **On result rows.** After the query's stages ran, a row that matches the exception is
   dropped. This makes an exception on a `stats ... by` column, or on the alert's group
   value, work at once, also for events that were already counted.

The second step is applied only when every field the exception names is a column of the
row. For a rule that counts `by client.ipAddress`, an exception on `client.ipAddress`
removes that address's row, and an exception on `actor.alternateId` removes that
account's events from every address's count.

### Expiry

Give an exception an expiry whenever its reason is temporary: a migration, a
penetration test, a vendor's maintenance window. After `expires_at`, events with a later
`_time` and evaluations at a later time are no longer exempt. An expiry in the past is
refused when you create the exception. An exception without an expiry applies until
someone deletes it.

## Exception or rule change

| Situation | Do this |
|---|---|
| One known account, host or address triggers a sound rule | Add an exception with the reason |
| The rule is noisy for a temporary reason | Add an exception with `expires_at` |
| The threshold is wrong for everyone | Change the rule's `where` and backtest it |
| The rule fires again and again for the same group | Raise `dedup`; see [Deduplication](deduplication.md) |
| The rule's idea is wrong for your environment | Pause it. For a pack rule, your change survives pack upgrades; see [Rule packs](rule-packs.md) |

Changing what an active rule detects can send it back to staging. Adding an exception
does not change the rule's status, and on an active rule it needs `rules:promote`. See
[Staging and promotion](staging-and-promotion.md).

## Maintenance windows

A maintenance window mutes a rule, or every rule of a pack, between two times. Use it
for planned work that you know will trip a rule: a key rotation, a migration, a
penetration test.

```bash
curl -X POST http://127.0.0.1:8280/v1/rules/aws.iam.access-key-created-for-another-user/maintenance-windows \
  -H "Authorization: Bearer $API_KEY" -H "Content-Type: application/json" \
  -d '{"start": "2026-12-21T00:00:00Z", "end": "2026-12-21T06:00:00Z", "reason": "Key rotation"}'
```

```json
{
  "id": "mw_135229b3058d3ee1",
  "scope": "rule",
  "target": "aws.iam.access-key-created-for-another-user",
  "start": "2026-12-21T00:00:00.000Z",
  "end": "2026-12-21T06:00:00.000Z",
  "reason": "Key rotation",
  "author": "detection_engineer-user",
  "created_at": "2026-12-20T10:00:00.000Z",
  "mutes_active": true,
  "state": "scheduled"
}
```

| Request | Does |
|---|---|
| `POST /v1/rules/{id}/maintenance-windows` | Mute one rule. `start` defaults to now; send `end`, or `duration` such as `2h`; `reason` is required |
| `GET /v1/rules/{id}/maintenance-windows` | The rule's windows and those of its pack |
| `DELETE /v1/rules/{id}/maintenance-windows/{wid}` | End a running window now, or remove one that has not started |
| `POST /v1/rule-packs/{id}/maintenance-windows`, `GET /v1/rule-packs/{id}/maintenance-windows`, `DELETE /v1/rule-packs/{id}/maintenance-windows/{wid}` | The same for every rule of a pack |

- **What is muted.** A detection is muted when the newest event it is made from lies
  inside the window. It is still recorded, with `muted: true` and the window's id, so
  you can see afterwards what the work set off. It opens no alert and is sent to no
  sink.
- **Events decide, not the clock.** A detection made after the window ended from events
  inside it stays muted. Ending a window early keeps what it muted: the window is kept
  with its `end` set to now, and the answer says `"ended": true`.
- **Shown on the rule.** `GET /v1/rules/{id}` has `muted`, `muted_until` and
  `maintenance_windows`; rule health has `muted`.
- **Audited.** Creating and ending a window is written to the audit log with the author
  and the reason.
- **Permissions.** `rules:write`, and `rules:promote` as well when the rule, or any rule
  of the pack, is active, because muting an active rule changes what people are alerted
  to. Whether a rule is active is read when the window is written or ended. When
  someone promotes the rule at the same moment, one of the two requests comes first:
  either the rule is active by then and a request without `rules:promote` is refused
  with 403, or the window is there when the promotion is answered.
- **A window made without `rules:promote` never mutes an active rule.** Such a window
  can only be made while the rule, or every rule of the pack, is in staging or paused.
  It stays that: when a rule it covers is promoted later, or an active rule comes into
  the pack later, the rule alerts as if the window were not there, and its page does
  not call it muted. The window says so with `"mutes_active": false`. To mute the rule,
  someone with `rules:promote` makes the window. Moving an active rule to another pack
  needs `rules:promote` as well; see
  [Staging and promotion](staging-and-promotion.md).
- **Several servers.** A window, its early end and an override are in force on every
  server that shares the data directory, whichever of them answered the request: the
  server that evaluates the rules reads them again at its next evaluation.

## Severity and dedup overrides

To change the severity or the dedup window of a rule without editing it, for example a
pack rule that you want to keep upgradable, set an override:

```bash
curl -X PUT http://127.0.0.1:8280/v1/rules/aws.iam.access-key-created-for-another-user/overrides \
  -H "Authorization: Bearer $API_KEY" -H "Content-Type: application/json" \
  -d '{"severity": "medium", "dedup": "6h"}'
```

```json
{
  "rule_id": "aws.iam.access-key-created-for-another-user",
  "overrides": {"severity": "medium", "dedup": "6h", "rule_severity": "high",
                "rule_dedup": "1h", "at": "2026-12-20T10:00:00.000Z",
                "by": "detection_engineer-user"},
  "effective_severity": "medium"
}
```

The rule's own text is unchanged, so a pack upgrade does not see a local edit.
Detections and alerts made from then on carry the overridden severity, and the rule
shows `overrides` and `effective_severity`. The body replaces the overrides: a key that
is `null` or left out is not overridden, and `{}` removes both. Only `severity` and
`dedup` can be overridden, and `dedup` may be at most 30 days. An override of an
active rule needs `rules:promote` in addition to `rules:write`. As with a maintenance
window, whether the rule is active is read when the override is written, so a rule that
was promoted at the same moment is not given an override by a caller who may not
promote. The change is audited.

The dedup window itself is explained in [Deduplication](deduplication.md). A rule in
`staging` records what it would raise and alerts nobody; see
[Staging and promotion](staging-and-promotion.md).

## Find the rules that need tuning

`GET /v1/rules/noise` counts, for each rule, the alerts opened in a time range and how
they were judged. `start` and `end` set the range; the default is the last 7 days. This
is one rule from the server code, after its only alert was closed as a false positive:

```json
{
  "rule_id": "docs.okta.failed-sign-ins-by-address",
  "rule_name": "Many failed Okta sign-ins from one address",
  "severity": "medium",
  "status": "active",
  "alerts": 1,
  "open": 0,
  "acknowledged": 1,
  "closed": 0,
  "true_positive": 0,
  "false_positive": 1,
  "benign": 0,
  "duplicate": 0,
  "judged": 1,
  "suppressed": 1,
  "groups": 1,
  "false_positive_rate": 1.0,
  "alerts_per_day": 0.14,
  "noisy": false
}
```

| Field | Meaning |
|---|---|
| `alerts`, `alerts_per_day` | Alerts opened in the range |
| `true_positive`, `false_positive`, `benign`, `duplicate` | How closed alerts were judged; see [Alerts](../triage/alerts.md) |
| `judged` | Alerts with a judgment |
| `false_positive_rate` | False positives divided by judged alerts. `null` when nothing was judged |
| `suppressed` | Detections that dedup kept from becoming alerts |
| `groups` | Distinct group values that fired |
| `noisy` | `true` when the rule opened 20 or more alerts a day, or when at least 5 alerts were judged and half or more were false positives |

The report is only as good as the judgments. Close alerts with a resolution; an alert
closed without one says nothing about the rule.

### A tuning routine

1. Open the noise report once a week. Sort by `alerts`.
2. For each noisy rule, look at `groups`. A few group values that produce most alerts
   call for exceptions; many values call for a higher threshold.
3. Run a backtest with the change over the last 30 days and compare `alerts`.
4. Review the exceptions that expire soon and the ones without an expiry.

You can run the same analysis as a query, because every detection is in the
`_detections` index:

```query
_index=_detections status=active suppressed=false | stats count() as detections by rule_id | sort -detections | head 20
```

## Limits

- An exception belongs to one rule. There is no global exception that applies to every
  rule; add it to each rule, or filter the events out at ingest with a
  [transform step](../transform/steps.md) if no rule should ever see them.
- An exception filter is a filter, not a pipeline. It cannot use `stats` or `lookup`.
  To exempt a list of values, name them in the filter: `client.ipAddress in (198.51.100.7, 198.51.100.8)`.
- An exception hides matches. It also hides an attacker who uses the exempted account.
  Keep filters as narrow as the reason, and prefer an expiry.
- The noise thresholds (20 alerts a day, half of at least 5 judged) are fixed.
