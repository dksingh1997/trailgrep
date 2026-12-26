---
title: First-seen rules
description: Raise an alert the first time a value, a value for one user, or a combination of values is seen, with a baseline and a learning period the server keeps for you.
order: 12
---

# First-seen rules

A first-seen rule raises an alert when something appears that was not there before: an
identity that never signed in, a country that is new for one user, an identity in a
namespace it never touched. You name the fields. Trailgrep remembers what it has seen for
them, tells new from known, and keeps quiet until it has enough history to compare with.

It is a rule kind of its own, `type: new_value`. Everything else about it is a rule like
any other: it has tests, versions, a staging status, exceptions and a backtest.

## The shortest example

```yaml
id: docs.okta.sign-in-from-new-country-shortest
name: Sign-in from a country that is new for the user
severity: low
type: new_value
query: _type=okta:system eventType=user.session.start outcome.result=SUCCESS
fields: [client.geographicalContext.country]
scope: [actor.alternateId]
```

`query` says which events count. `fields` is what must be new. `scope` says for whom: a
country is judged against the countries of the same `actor.alternateId`, not against
everybody's. With the defaults, a value counts as known for 30 days after it was last
seen, and a user raises nothing until there is a week of their sign-ins to compare with.

## The keys

| Key | Meaning | Default |
|---|---|---|
| `type` | `new_value`. May be left out: a rule with `fields` is a first-seen rule | |
| `query` | A filter. No pipe stages: the rule groups the events itself | required |
| `fields` | The value that must be new. Several names make a combination | required |
| `scope` | The key the value must be new for. Leave it out for new at all | none |
| `baseline` | How long a value stays known after it was last seen. At most `90d`, at least the `window` | `30d` |
| `learning` | How much history there must be before the rule raises anything. At most the `baseline`; `0s` switches it off | `7d` |

`fields` and `scope` may name at most four fields together, and a field is in one of
them, not both. `group_by` is always `scope` followed by `fields`; you do not write it.
`window`, `every`, `dedup`, `alert`, `tags`, `tests` and the other keys mean what they
mean in [every rule](writing-rules.md).

An event that lacks one of the fields is not judged. Values are compared as text,
exactly as they are in the event.

## Three shapes

### New at all

No `scope`: the value is compared with everything the rule has seen. This rule raises
the first console sign-in of an identity.

```yaml
id: docs.aws.console-sign-in-by-new-identity
name: Console sign-in by an identity that never signed in before
severity: low
status: staging
type: new_value
query: _type=aws:cloudtrail eventName=ConsoleLogin responseElements.ConsoleLogin=Success
fields: [userIdentity.arn]
baseline: 30d
learning: 7d
window: 15m
every: 5m
dedup: 1d
tags: [attack.initial-access, attack.t1078.004]
alert:
  title: "First console sign-in of {{ new_value }}"
  fields:
    - {label: "Identities seen before", value: "{{ known_count }}"}
    - {label: "History since", value: "{{ history_since }}"}
tests:
  - name: fires for an identity the account has not seen
    now: "2026-12-20T10:10:00Z"
    events:
      - {_time: "2026-12-08T09:00:00Z", _type: "aws:cloudtrail", eventName: ConsoleLogin, responseElements: {ConsoleLogin: Success}, userIdentity: {arn: "arn:aws:iam::111122223333:user/alice"}}
      - {_time: "2026-12-20T10:05:00Z", _type: "aws:cloudtrail", eventName: ConsoleLogin, responseElements: {ConsoleLogin: Success}, userIdentity: {arn: "arn:aws:iam::111122223333:user/mallory"}}
    expect: {alerts: 1, groups: ["arn:aws:iam::111122223333:user/mallory"]}
  - name: quiet for an identity that signs in every week
    now: "2026-12-20T10:10:00Z"
    events:
      - {_time: "2026-12-08T09:00:00Z", _type: "aws:cloudtrail", eventName: ConsoleLogin, responseElements: {ConsoleLogin: Success}, userIdentity: {arn: "arn:aws:iam::111122223333:user/alice"}}
      - {_time: "2026-12-20T10:05:00Z", _type: "aws:cloudtrail", eventName: ConsoleLogin, responseElements: {ConsoleLogin: Success}, userIdentity: {arn: "arn:aws:iam::111122223333:user/alice"}}
    expect: {alerts: 0}
  - name: quiet while the rule has less than a week of history
    now: "2026-12-20T10:10:00Z"
    events:
      - {_time: "2026-12-18T09:00:00Z", _type: "aws:cloudtrail", eventName: ConsoleLogin, responseElements: {ConsoleLogin: Success}, userIdentity: {arn: "arn:aws:iam::111122223333:user/alice"}}
      - {_time: "2026-12-20T10:05:00Z", _type: "aws:cloudtrail", eventName: ConsoleLogin, responseElements: {ConsoleLogin: Success}, userIdentity: {arn: "arn:aws:iam::111122223333:user/mallory"}}
    expect: {alerts: 0}
```

### New for a key

With `scope`, every key has its own set of known values. Brazil is new for Alice even
when half the company signs in from there.

```yaml
id: docs.okta.sign-in-from-new-country
name: Sign-in from a country that is new for the user
severity: low
status: staging
type: new_value
query: _type=okta:system eventType=user.session.start outcome.result=SUCCESS
fields: [client.geographicalContext.country]
scope: [actor.alternateId]
baseline: 30d
learning: 7d
window: 15m
every: 5m
dedup: 1d
tags: [attack.initial-access, attack.t1078.004]
alert:
  title: "{{ actor.alternateId }} signed in from {{ new_value }} for the first time"
  fields:
    - {label: "Seen before", value: "{{ known_before }}"}
    - {label: "History since", value: "{{ history_since }}"}
tests:
  - name: fires for a country that is new for the user
    now: "2026-12-20T10:10:00Z"
    events:
      - {_time: "2026-12-08T09:00:00Z", _type: "okta:system", eventType: user.session.start, outcome: {result: SUCCESS}, actor: {alternateId: alice@example.com}, client: {geographicalContext: {country: Ireland}}}
      - {_time: "2026-12-20T10:05:00Z", _type: "okta:system", eventType: user.session.start, outcome: {result: SUCCESS}, actor: {alternateId: alice@example.com}, client: {geographicalContext: {country: Brazil}}}
    expect: {alerts: 1, groups: ["alice@example.com|Brazil"]}
  - name: quiet for a country the user was in before
    now: "2026-12-20T10:10:00Z"
    events:
      - {_time: "2026-12-08T09:00:00Z", _type: "okta:system", eventType: user.session.start, outcome: {result: SUCCESS}, actor: {alternateId: alice@example.com}, client: {geographicalContext: {country: Brazil}}}
      - {_time: "2026-12-20T10:05:00Z", _type: "okta:system", eventType: user.session.start, outcome: {result: SUCCESS}, actor: {alternateId: alice@example.com}, client: {geographicalContext: {country: Brazil}}}
    expect: {alerts: 0}
  - name: quiet for a user with two days of history
    now: "2026-12-20T10:10:00Z"
    events:
      - {_time: "2026-12-18T09:00:00Z", _type: "okta:system", eventType: user.session.start, outcome: {result: SUCCESS}, actor: {alternateId: bob@example.com}, client: {geographicalContext: {country: Ireland}}}
      - {_time: "2026-12-20T10:05:00Z", _type: "okta:system", eventType: user.session.start, outcome: {result: SUCCESS}, actor: {alternateId: bob@example.com}, client: {geographicalContext: {country: Brazil}}}
    expect: {alerts: 0}
```

### A new combination

Several `fields` and no `scope`: the combination must be new, although each half may be
well known. Alice opens shells, and people open shells in `payments`. Alice in
`payments` is new.

```yaml
id: docs.k8s.shell-in-new-namespace
name: Identity opened a shell in a namespace for the first time
severity: low
status: staging
type: new_value
query: _type=k8s:audit verb=create objectRef.resource=pods objectRef.subresource=exec
fields: [user.username, objectRef.namespace]
baseline: 30d
learning: 7d
window: 15m
every: 5m
dedup: 1d
tags: [attack.execution, attack.t1609]
alert:
  title: "{{ user.username }} opened a shell in {{ objectRef.namespace }} for the first time"
tests:
  - name: fires for a pair that was not seen, although both halves were
    now: "2026-12-20T10:10:00Z"
    events:
      - {_time: "2026-12-08T09:00:00Z", _type: "k8s:audit", verb: create, user: {username: alice@example.com}, objectRef: {resource: pods, subresource: exec, namespace: web}}
      - {_time: "2026-12-09T09:00:00Z", _type: "k8s:audit", verb: create, user: {username: bob@example.com}, objectRef: {resource: pods, subresource: exec, namespace: payments}}
      - {_time: "2026-12-20T10:05:00Z", _type: "k8s:audit", verb: create, user: {username: alice@example.com}, objectRef: {resource: pods, subresource: exec, namespace: payments}}
    expect: {alerts: 1, groups: ["alice@example.com|payments"]}
  - name: quiet for a pair seen last week
    now: "2026-12-20T10:10:00Z"
    events:
      - {_time: "2026-12-08T09:00:00Z", _type: "k8s:audit", verb: create, user: {username: alice@example.com}, objectRef: {resource: pods, subresource: exec, namespace: web}}
      - {_time: "2026-12-20T10:05:00Z", _type: "k8s:audit", verb: create, user: {username: alice@example.com}, objectRef: {resource: pods, subresource: exec, namespace: web}}
    expect: {alerts: 0}
```

The two forms differ in learning. With `scope: [user.username]` and
`fields: [objectRef.namespace]`, an identity with less than a week of history raises
nothing. Without a scope the week is counted for the rule as a whole, so the first shell
of an identity nobody has seen is an alert. Choose by whether that first appearance is
something you want to hear about.

## What counts as new, and when the rule stays quiet

**Baseline.** A combination is known from the moment it is seen until it has not been
seen for `baseline`. After that it is forgotten, and new again when it returns.

**Learning.** A new combination raises an alert only when there is `learning` of
history to compare it with:

- With `scope`, history of that key: the oldest thing the rule knows for the key must be
  at least `learning` old. A user's first country raises nothing. Another country a week
  later does.
- Without `scope`, history of the rule: its first matching event must be that old.

History starts with the events, not with the day the rule was saved. The first time a
rule is evaluated, Trailgrep fills what it knows from the events of the last `baseline`
with one aggregation, so a rule added today can alert today when the data is there. The
same aggregation covers any stretch the rule did not evaluate, because the server was
down or the rule was paused.

In a test, the events older than the window are that history. This is why the firing
tests above carry an event from twelve days before `now`.

## The alert

The alert's group is the combination. The row behind the title and the summary fields
holds the fields of `scope` and `fields`, and:

| Column | Holds |
|---|---|
| `new_value` | The values of `fields`, joined with ` / ` when there are several |
| `known_before` | What was known for the same scope key, most recently seen first, at most 20 |
| `known_count` | How many values were known for the key |
| `history_since` | When the history of the key, or of the rule, begins |
| `events`, `first_seen`, `last_seen` | How often and when the combination was seen in the window |

```json
{
  "rule_id": "docs.okta.sign-in-from-new-country",
  "title": "alice@example.com signed in from Brazil for the first time",
  "group": {"actor.alternateId": "alice@example.com", "client.geographicalContext.country": "Brazil"},
  "group_value": "alice@example.com|Brazil",
  "fields": [
    {"label": "Seen before", "value": "Ireland, France"},
    {"label": "History since", "value": "2026-11-21T08:02:11.000Z"}
  ]
}
```

These columns are made from the rule's `fields` and `scope`. A reader whose role hides
one of those fields is not shown the title or the summary fields made from them, as with
any other alert.

## Backtest and retro hunt

A backtest of a first-seen rule reads no events. One aggregation over the baseline
before the range and the range itself gives the moment every combination was first seen.
The ones first seen inside the range, with enough history before them, are what the rule
would have raised. The report says `"mode": "new_value"`:

```json
{
  "mode": "new_value",
  "alerts": 1,
  "evaluations": 2,
  "queries": 2,
  "new_value": {
    "partial": false,
    "combinations": 5,
    "candidates": 2,
    "still_learning": 1,
    "history_from": "2026-11-19T10:00:00.000Z",
    "baseline": "30d",
    "learning": "7d"
  }
}
```

`combinations` is how many the history holds, `candidates` how many were first seen
inside the range, and `still_learning` how many of those raised nothing because their
key had too little history. Besides the aggregation, one small read for each alert that
is shown, at most 100, fetches its sample events; here that is the second query. The
same path serves [a retro hunt](retro-hunt.md), so a first-seen rule costs one
aggregation however long the range is.

## What the rule remembers

For every combination the rule keeps a hash of the values, when it was first and last
seen, and the values themselves. This is stored on the server next to the other state of
the rule engine and survives a restart.

```bash
curl -s -H "Authorization: Bearer $TRAILGREP_TOKEN" \
  "$TRAILGREP_URL/v1/rules/docs.okta.sign-in-from-new-country"
```

The answer carries `seen`:

```json
{
  "seen": {
    "entries": 4180,
    "cap": 50000,
    "since": "2026-11-20T10:00:00.000Z",
    "seeded": true,
    "complete": true,
    "quiet_until": null,
    "covered_to": "2026-12-20T10:05:00.000Z",
    "full": false,
    "evicted": 0,
    "notes": []
  }
}
```

- A rule keeps at most 50,000 combinations. Above that, the ones not seen for the
  longest are dropped, `full` is true, and `notes` says that a dropped value will look
  new when it returns. Narrow the filter, or use fewer or coarser fields.
- When the history holds more combinations than the engine can list, `complete` is
  false. The rule then raises nothing until `quiet_until`, one learning period after its
  first evaluation, because it cannot tell new from not listed.
- The same object is in each row of `GET /v1/rules/health`. See
  [Rule health](rule-health.md).

What the rule knows starts again when its `query`, `fields`, `scope` or `baseline`
change, and is deleted with the rule. Changing `learning`, the alert text or the
severity keeps it.

## Exceptions, tuning, staging and versions

- An [exception](tuning-and-exceptions.md) is a filter on the events, as for any rule.
  Events it excludes are neither raised nor remembered.
- A rule in [staging](staging-and-promotion.md) learns and records detections without
  opening alerts. Promote it when the detections are the ones you want.
- A severity or dedup override applies as for any rule and does not touch what the rule
  remembers. During a [maintenance window](tuning-and-exceptions.md) a new value opens
  no alert and is remembered all the same, so it does not alert when the window ends.
- Every change is a version, and a revert brings the old keys back. A revert that
  changes `fields`, `scope`, `baseline` or the query starts the learning again.

## Rules that ship

Fifteen first-seen rules are in the [rule packs](rule-packs.md). All use a 30-day
baseline and a 7-day learning period.

| Rule | Severity | New | For |
|---|---|---|---|
| `aws.signin.console-login-by-new-identity` | low | `userIdentity.arn` | anyone |
| `aws.signin.console-login-from-new-country` | medium | `ecs.source.geo.country_iso_code` | `userIdentity.arn` |
| `aws.iam.access-key-used-from-new-address` | low | `sourceIPAddress` | `userIdentity.accessKeyId` |
| `aws.iam.sensitive-action-first-use-by-user` | medium | `eventName` | `userIdentity.arn` |
| `aws.iam.sensitive-action-first-use-by-role` | low | `eventName` | `userIdentity.sessionContext.sessionIssuer.arn` |
| `aws.sts.user-assumed-new-role` | medium | `requestParameters.roleArn` | `userIdentity.arn` |
| `aws.sts.role-assumed-new-role` | low | `requestParameters.roleArn` | `userIdentity.sessionContext.sessionIssuer.arn` |
| `okta.signin-from-new-country` | low | `client.geographicalContext.country` | `actor.alternateId` |
| `okta.admin-console-from-new-country` | medium | `client.geographicalContext.country` | `actor.alternateId` |
| `okta.admin-console-from-new-device` | low | `client.userAgent.os`, `client.userAgent.browser` | `actor.alternateId` |
| `okta.admin-console-from-new-network` | low | `securityContext.asNumber` | `actor.alternateId` |
| `github.activity-from-new-country` | low | `actor_location.country_code` | `actor` |
| `github.programmatic-access-first-used` | low | `programmatic_access_type` | `actor` |
| `k8s.secret.first-read-by-service-account` | medium | `user.username`, `objectRef.namespace` | anyone |
| `k8s.pod.exec-first-in-namespace` | low | `user.username`, `objectRef.namespace` | anyone |

CloudTrail carries no country. `aws.signin.console-login-from-new-country` reads the
country the [GeoIP step](../transform/geoip.md) writes, and matches nothing without it.

To list the first-seen rules you have, the shipped ones you installed and your own, filter
the rule list by type:

```bash
curl -s -H "Authorization: Bearer $TRAILGREP_API_KEY" \
  "$TRAILGREP_API_URL/v1/rules?type=new_value"
```

The other values of `type` are `event`, `threshold` and `correlation`; several are given
with commas. The filter reads what a rule is and not how it was stored, so it also finds
a first-seen rule that was written without `type`. It answers with no items when no
first-seen rule is installed: the fifteen above arrive with their packs.

## Limits

- The query is a filter. A first-seen rule cannot count, so "first time a user does this
  more than ten times" is a threshold rule, not this.
- At most four fields in `fields` and `scope` together, a baseline of at most 90 days,
  and 50,000 remembered combinations per rule.
- A rule with more than two fields in `fields` and `scope` together reads events to
  build its history, because the engine groups by two fields at most. With one or two
  fields the history is one aggregation.
- A backtest counts a combination once. One that returns inside the range after more
  than `baseline` of silence is raised again by the live rule and not by the backtest.
  The report's warning says so.
- A combination left out by an exception is not remembered. It is new when the
  exception ends.
- The rule reads a stretch of the past once. An old event that is indexed later, for a
  time the rule has already covered, does not become history.
- The alert's "why" text is the general one ("1 matching event in 15m for ..."). The
  new value and what was known are in the title and summary fields you write.
- A rule that an earlier build saved is stored without the `type` key. It is the same
  rule: it is read, listed, filtered and shown as a first-seen rule, and it is stored
  with `type: new_value` the next time it is saved.
