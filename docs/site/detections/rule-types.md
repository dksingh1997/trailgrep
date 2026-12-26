---
title: Rule types
description: Pick the rule pattern that fits what you want to detect, and adapt a worked example of it.
order: 10
---

# Rule types

Trailgrep has one rule format. Most of what people call rule types are patterns of the
query. Two are kinds the rule names itself: a first-seen rule, which has `fields`, and a
correlation rule. This page shows seven patterns, each as a complete rule with tests.
Every rule on this page is loaded with the real rule loader and run through the rule
checker by the documentation tests, so you can copy one and change it.

| Pattern | Fires when | Evaluated as |
|---|---|---|
| Single event | One event matches | Stream |
| Threshold | The number of matching events passes a limit | Stream |
| Grouped threshold | The limit is passed for one user, address or host | Stream |
| New value | A value appears that was not seen in the past weeks | Stream |
| Baseline | A count is far above its own history | Scheduled |
| Correlation and sequence | Several rules fire for the same entity | Correlation |
| Threat-intel match | A field holds a value from a list of indicators | Scheduled |

The right column is the mode the planner chose for the example. See
[Streaming and scheduled evaluation](streaming-and-scheduled.md) for what it means.

## The shortest example

The pattern is in the query, not in a key of the rule. A filter alone is a single-event
rule. Every failed sign-in is a match:

```query
_type=okta:system eventType=user.session.start outcome.result=FAILURE
```

Count the matches for each address and keep the addresses over a limit, and the same
filter is a grouped threshold:

```query
_type=okta:system eventType=user.session.start outcome.result=FAILURE
| stats count() as failures, dc(actor.alternateId) as accounts by client.ipAddress
| where failures >= 4 and accounts >= 2
```

The second query is the one of the grouped threshold rule below. A correlation rule
names its kind with `type: correlation`. A first-seen rule is known by its `fields` key,
and may say `type: new_value` as well.

## Single event

Use this when one event is enough, such as a root sign-in or a deleted trail. The query
is a filter. `group_by` decides whether two matches are one alert or two: here, one
alert for each AWS account.

```yaml
id: docs.aws.root-console-login
name: AWS root user signed in to the console
description: The root user of an AWS account signed in to the console.
severity: high
status: staging
query: |
  _type=aws:cloudtrail eventName=ConsoleLogin userIdentity.type=Root responseElements.ConsoleLogin=Success
window: 5m
every: 1m
group_by: [recipientAccountId]
dedup: 1h
tags: [attack.initial-access, attack.t1078.004]
alert:
  title: "Root sign-in to AWS account {{ recipientAccountId }} from {{ sourceIPAddress }}"
  fields:
    - {label: Account, value: "{{ recipientAccountId }}"}
    - {label: Source address, value: "{{ sourceIPAddress }}"}
tests:
  - name: fires on a root sign-in
    now: "2026-12-20T10:05:00Z"
    events:
      - {_time: "2026-12-20T10:03:00Z", _type: "aws:cloudtrail", eventName: ConsoleLogin,
         userIdentity: {type: Root}, recipientAccountId: "111122223333",
         sourceIPAddress: "203.0.113.80", responseElements: {ConsoleLogin: Success}}
    expect: {alerts: 1, groups: ["111122223333"]}
  - name: quiet for an IAM user
    now: "2026-12-20T10:05:00Z"
    events:
      - {_time: "2026-12-20T10:03:00Z", _type: "aws:cloudtrail", eventName: ConsoleLogin,
         userIdentity: {type: IAMUser, userName: alice}, recipientAccountId: "111122223333",
         sourceIPAddress: "198.51.100.7", responseElements: {ConsoleLogin: Success}}
    expect: {alerts: 0}
```

## Threshold

Use this when single events are normal and many of them are not. `stats` counts the
matches in the window and `where` sets the limit. Without `by`, there is one count for
the whole window and at most one alert.

```yaml
id: docs.aws.access-denied-burst
name: Burst of access-denied errors in AWS
severity: medium
status: staging
query: |
  _type=aws:cloudtrail errorCode=AccessDenied
  | stats count() as denied
  | where denied >= 5
window: 10m
every: 1m
dedup: 30m
tags: [attack.discovery, attack.t1580]
alert:
  title: "{{ denied }} access-denied errors in 10 minutes"
tests:
  - name: fires at five errors
    now: "2026-12-20T10:10:00Z"
    events:
      - {_time: "2026-12-20T10:01:00Z", _type: "aws:cloudtrail", eventName: ListBuckets, errorCode: AccessDenied}
      - {_time: "2026-12-20T10:02:00Z", _type: "aws:cloudtrail", eventName: ListUsers, errorCode: AccessDenied}
      - {_time: "2026-12-20T10:03:00Z", _type: "aws:cloudtrail", eventName: ListRoles, errorCode: AccessDenied}
      - {_time: "2026-12-20T10:04:00Z", _type: "aws:cloudtrail", eventName: GetAccountSummary, errorCode: AccessDenied}
      - {_time: "2026-12-20T10:05:00Z", _type: "aws:cloudtrail", eventName: DescribeInstances, errorCode: AccessDenied}
    expect: {alerts: 1}
  - name: quiet below the threshold
    now: "2026-12-20T10:10:00Z"
    events:
      - {_time: "2026-12-20T10:01:00Z", _type: "aws:cloudtrail", eventName: ListBuckets, errorCode: AccessDenied}
    expect: {alerts: 0}
```

## Grouped threshold

Use this when the limit applies to each user, address or host. `stats ... by` gives one
row for each value, the `where` after it keeps the rows over the limit, and `group_by`
makes each remaining row its own alert. This rule also counts distinct accounts, so that
one person who forgot a password does not fire it.

```yaml
id: docs.okta.failed-sign-ins-by-address
name: Many failed Okta sign-ins from one address
severity: medium
status: staging
query: |
  _type=okta:system eventType=user.session.start outcome.result=FAILURE
  | stats count() as failures, dc(actor.alternateId) as accounts by client.ipAddress
  | where failures >= 4 and accounts >= 2
window: 15m
every: 1m
group_by: [client.ipAddress]
dedup: 1h
tags: [attack.credential-access, attack.t1110.003]
alert:
  title: "{{ failures }} failed sign-ins for {{ accounts }} accounts from {{ client.ipAddress }}"
tests:
  - name: one alert for the address that guesses
    now: "2026-12-20T10:15:00Z"
    events:
      - {_time: "2026-12-20T10:01:00Z", _type: "okta:system", eventType: user.session.start, outcome: {result: FAILURE}, actor: {alternateId: alice@example.com}, client: {ipAddress: "203.0.113.80"}}
      - {_time: "2026-12-20T10:02:00Z", _type: "okta:system", eventType: user.session.start, outcome: {result: FAILURE}, actor: {alternateId: bob@example.com}, client: {ipAddress: "203.0.113.80"}}
      - {_time: "2026-12-20T10:03:00Z", _type: "okta:system", eventType: user.session.start, outcome: {result: FAILURE}, actor: {alternateId: carol@example.com}, client: {ipAddress: "203.0.113.80"}}
      - {_time: "2026-12-20T10:04:00Z", _type: "okta:system", eventType: user.session.start, outcome: {result: FAILURE}, actor: {alternateId: alice@example.com}, client: {ipAddress: "203.0.113.80"}}
      - {_time: "2026-12-20T10:05:00Z", _type: "okta:system", eventType: user.session.start, outcome: {result: FAILURE}, actor: {alternateId: dave@example.com}, client: {ipAddress: "198.51.100.7"}}
    expect: {alerts: 1, groups: ["203.0.113.80"]}
  - name: quiet for one user who mistypes a password
    now: "2026-12-20T10:15:00Z"
    events:
      - {_time: "2026-12-20T10:01:00Z", _type: "okta:system", eventType: user.session.start, outcome: {result: FAILURE}, actor: {alternateId: alice@example.com}, client: {ipAddress: "198.51.100.7"}}
      - {_time: "2026-12-20T10:02:00Z", _type: "okta:system", eventType: user.session.start, outcome: {result: FAILURE}, actor: {alternateId: alice@example.com}, client: {ipAddress: "198.51.100.7"}}
    expect: {alerts: 0}
```

The functions a stream rule can use in `stats` are `count`, `sum`, `min`, `max`, `dc`
and `values`. Any other function makes the rule scheduled.

## New value

Use this to find a first: a user in a new region, a new country for a sign-in, an
identity in a namespace it never touched. This is a rule kind of its own, the first-seen
rule. The query is a filter, and three keys say what must be new:

- `fields` is the value that must be new, here the region.
- `scope` is the key it must be new for, here the user. Leave it out for a value that is
  new for everybody.
- `baseline` is how long a value stays known after it was last seen, and `learning` how
  much history a user needs before the rule raises anything for them.

```yaml
id: docs.aws.new-region-for-user
name: AWS user active in a region not used in 30 days
severity: low
status: staging
query: _type=aws:cloudtrail userIdentity.userName=*
fields: [awsRegion]
scope: [userIdentity.userName]
baseline: 30d
learning: 7d
window: 1h
every: 5m
dedup: 1d
tags: [attack.defense-evasion, attack.t1535]
alert:
  title: "{{ userIdentity.userName }} used {{ new_value }} for the first time in 30 days"
  fields:
    - {label: "Regions used before", value: "{{ known_before }}"}
tests:
  - name: fires on a region the user has not used
    now: "2026-12-20T10:30:00Z"
    events:
      - {_time: "2026-12-10T09:00:00Z", _type: "aws:cloudtrail", eventName: DescribeInstances, awsRegion: us-east-1, userIdentity: {userName: alice}}
      - {_time: "2026-12-20T10:10:00Z", _type: "aws:cloudtrail", eventName: RunInstances, awsRegion: ap-southeast-2, userIdentity: {userName: alice}}
    expect: {alerts: 1, groups: ["alice|ap-southeast-2"]}
  - name: quiet in the usual region
    now: "2026-12-20T10:30:00Z"
    events:
      - {_time: "2026-12-10T09:00:00Z", _type: "aws:cloudtrail", eventName: DescribeInstances, awsRegion: us-east-1, userIdentity: {userName: alice}}
      - {_time: "2026-12-20T10:10:00Z", _type: "aws:cloudtrail", eventName: RunInstances, awsRegion: us-east-1, userIdentity: {userName: alice}}
    expect: {alerts: 0}
  - name: quiet for a user with two days of history
    now: "2026-12-20T10:30:00Z"
    events:
      - {_time: "2026-12-18T09:00:00Z", _type: "aws:cloudtrail", eventName: DescribeInstances, awsRegion: us-east-1, userIdentity: {userName: bob}}
      - {_time: "2026-12-20T10:10:00Z", _type: "aws:cloudtrail", eventName: RunInstances, awsRegion: ap-southeast-2, userIdentity: {userName: bob}}
    expect: {alerts: 0}
```

Trailgrep keeps what it has seen for each user, so the rule does not search 30 days of
events at every evaluation, and a rule added today is filled from the events that are
already there. [First-seen rules](first-seen-rules.md) has the three shapes (new at all,
new for a key, a new combination), what the alert carries and how the rule is backtested.

> **Note** A first-seen rule cannot count. For "new, and more than ten times", write the
> lookback yourself: a `let` table with the pairs seen in the past
> (`earliest=@start-30d latest=@start`) and `join type=anti` against it in the window.
> That query runs at every evaluation.

## Baseline

Use this when "too many" depends on who it is. The `let` table holds each user's
average over the past week; the current window is joined to it and compared. Users
without history are left out by `join type=inner`, which keeps a new employee from
firing the rule on the first day.

```yaml
id: docs.aws.s3-downloads-above-baseline
name: S3 downloads far above the user's daily baseline
severity: medium
status: staging
query: |
  let baseline = {{ earliest=@start-7d latest=@start _type=aws:cloudtrail eventName=GetObject userIdentity.userName=*
                   | stats count() as week_total by userIdentity.userName
                   | eval daily_avg = week_total / 7
                   | fields userIdentity.userName, daily_avg }};
  _type=aws:cloudtrail eventName=GetObject userIdentity.userName=*
  | stats count() as downloads by userIdentity.userName
  | join type=inner $baseline on userIdentity.userName
  | where downloads >= 5 and downloads > 3 * daily_avg
window: 1d
every: 1h
group_by: [userIdentity.userName]
dedup: 1d
tags: [attack.exfiltration, attack.t1530]
alert:
  title: "{{ userIdentity.userName }} downloaded {{ downloads }} objects; the daily average is {{ daily_avg }}"
tests:
  - name: fires when today is more than three times the average
    now: "2026-12-20T12:00:00Z"
    events:
      - {_time: "2026-12-16T09:00:00Z", _type: "aws:cloudtrail", eventName: GetObject, userIdentity: {userName: alice}}
      - {_time: "2026-12-17T09:00:00Z", _type: "aws:cloudtrail", eventName: GetObject, userIdentity: {userName: alice}}
      - {_time: "2026-12-20T09:00:00Z", _type: "aws:cloudtrail", eventName: GetObject, userIdentity: {userName: alice}}
      - {_time: "2026-12-20T09:01:00Z", _type: "aws:cloudtrail", eventName: GetObject, userIdentity: {userName: alice}}
      - {_time: "2026-12-20T09:02:00Z", _type: "aws:cloudtrail", eventName: GetObject, userIdentity: {userName: alice}}
      - {_time: "2026-12-20T09:03:00Z", _type: "aws:cloudtrail", eventName: GetObject, userIdentity: {userName: alice}}
      - {_time: "2026-12-20T09:04:00Z", _type: "aws:cloudtrail", eventName: GetObject, userIdentity: {userName: alice}}
    expect: {alerts: 1, groups: ["alice"]}
  - name: quiet for a user without history
    now: "2026-12-20T12:00:00Z"
    events:
      - {_time: "2026-12-20T09:00:00Z", _type: "aws:cloudtrail", eventName: GetObject, userIdentity: {userName: bob}}
    expect: {alerts: 0}
```

A baseline rule compares with an average. It does not model weekdays, seasons or
trends. If your data has a weekly cycle, compare with the same weekday by narrowing the
`let` query's time range.

## Correlation and sequence

Use this when single detections are weak and their combination is strong. A correlation
rule reads the detections of other rules. Its `entity` is the field whose value they
must share. Trailgrep finds that value in the member detection's group, or else in its
sample events.

The example needs a second member rule besides the grouped threshold above:

```yaml
id: docs.okta.mfa-factor-deactivated
name: Okta MFA factor deactivated
severity: low
status: staging
query: |
  _type=okta:system eventType=user.mfa.factor.deactivate
window: 5m
every: 1m
group_by: [actor.alternateId]
dedup: 1h
tags: [attack.persistence, attack.t1556.006]
alert:
  title: "{{ actor.alternateId }} deactivated an MFA factor from {{ client.ipAddress }}"
tests:
  - name: fires on a deactivated factor
    now: "2026-12-20T10:05:00Z"
    events:
      - {_time: "2026-12-20T10:03:00Z", _type: "okta:system", eventType: user.mfa.factor.deactivate, actor: {alternateId: alice@example.com}, client: {ipAddress: "203.0.113.80"}}
    expect: {alerts: 1, groups: ["alice@example.com"]}
  - name: quiet for another event type
    now: "2026-12-20T10:05:00Z"
    events:
      - {_time: "2026-12-20T10:03:00Z", _type: "okta:system", eventType: user.session.start, actor: {alternateId: alice@example.com}, client: {ipAddress: "203.0.113.80"}}
    expect: {alerts: 0}
```

The correlation rule fires when the first rule and then the second have a detection for
the same address within one hour:

```yaml
id: docs.correlation.guessing-then-factor-change
type: correlation
name: Password guessing from an address, then an MFA factor removed from it
severity: critical
status: staging
entity: client.ipAddress
within: 1h
sequence:
  - docs.okta.failed-sign-ins-by-address
  - docs.okta.mfa-factor-deactivated
dedup: 6h
tags: [attack.credential-access, attack.t1110.003, attack.persistence, attack.t1556.006]
alert:
  title: "{{ client.ipAddress }}: password guessing followed by an MFA factor change"
tests:
  - name: fires when the detections come in this order
    now: "2026-12-20T10:30:00Z"
    events:
      - {_time: "2026-12-20T09:50:00Z", _type: "trailgrep:detection", rule_id: docs.okta.failed-sign-ins-by-address,
         group: {client.ipAddress: "203.0.113.80"}}
      - {_time: "2026-12-20T10:10:00Z", _type: "trailgrep:detection", rule_id: docs.okta.mfa-factor-deactivated,
         group: {actor.alternateId: alice@example.com},
         samples: [{client: {ipAddress: "203.0.113.80"}}]}
    expect: {alerts: 1, groups: ["203.0.113.80"]}
  - name: quiet when the order is reversed
    now: "2026-12-20T10:30:00Z"
    events:
      - {_time: "2026-12-20T10:10:00Z", _type: "trailgrep:detection", rule_id: docs.okta.failed-sign-ins-by-address,
         group: {client.ipAddress: "203.0.113.80"}}
      - {_time: "2026-12-20T09:50:00Z", _type: "trailgrep:detection", rule_id: docs.okta.mfa-factor-deactivated,
         group: {actor.alternateId: alice@example.com},
         samples: [{client: {ipAddress: "203.0.113.80"}}]}
    expect: {alerts: 0}
  - name: quiet when the addresses differ
    now: "2026-12-20T10:30:00Z"
    events:
      - {_time: "2026-12-20T09:50:00Z", _type: "trailgrep:detection", rule_id: docs.okta.failed-sign-ins-by-address,
         group: {client.ipAddress: "203.0.113.80"}}
      - {_time: "2026-12-20T10:10:00Z", _type: "trailgrep:detection", rule_id: docs.okta.mfa-factor-deactivated,
         group: {actor.alternateId: alice@example.com},
         samples: [{client: {ipAddress: "198.51.100.7"}}]}
    expect: {alerts: 0}
```

| Key | Fires when |
|---|---|
| `sequence: [a, b, c]` | Each rule has a detection, each at or after the one before |
| `all_of: [a, b]` | Each rule has a detection, in any order |
| `any_of: {count: 2, rules: [a, b, c]}` | At least `count` different rules have a detection |

An entry may name several rules joined by `|`, written in quotes: `"a | b"`. A detection
of either rule is a detection of that entry, and the entry counts once. Use it when two
rules report the same step, as in
`sequence: [email.sublime.link-clicked-in-flagged-message, "m365.inbox-rule-forwards-mail | m365.inbox-rule-hides-mail"]`.

A test of a correlation rule feeds detections, written as events of the type
`trailgrep:detection` with a `rule_id` and a `group`. Member rules can stay in staging:
their detections are recorded and counted, but only the correlation rule alerts.
Suppressed detections count too.

These three rules were also run end to end in the server code: four failed sign-ins and
one factor change from `203.0.113.80` were ingested from a file, and after the next
evaluation the alert list held one alert for each rule, the correlation alert with the
title `203.0.113.80: password guessing followed by an MFA factor change`.

## Threat-intel match

Use this to compare a field with a list of known bad values. The list is a
[lookup table](../transform/lookup-tables.md); `lookuptable("name", "column")` reads one
column of it as a set, and `in` tests membership. The test supplies its own rows for the
table under `lookups`.

```yaml
id: docs.dns.query-for-listed-domain
name: DNS query for a domain on the threat list
severity: high
status: staging
query: |
  let bad = lookuptable("bad_domains", "indicator");
  _type=aws:route53resolver query_name in $bad
window: 5m
every: 1m
group_by: [srcaddr, query_name]
dedup: 1h
tags: [attack.command-and-control, attack.t1071.004]
alert:
  title: "{{ srcaddr }} looked up listed domain {{ query_name }}"
tests:
  - name: fires on a listed domain
    now: "2026-12-20T10:05:00Z"
    lookups:
      bad_domains:
        - {indicator: "bad.example.com."}
    events:
      - {_time: "2026-12-20T10:03:00Z", _type: "aws:route53resolver", query_name: "bad.example.com.", srcaddr: "198.51.100.7"}
      - {_time: "2026-12-20T10:04:00Z", _type: "aws:route53resolver", query_name: "www.example.com.", srcaddr: "198.51.100.7"}
    expect: {alerts: 1, groups: ["198.51.100.7|bad.example.com."]}
  - name: quiet when the table does not list the domain
    now: "2026-12-20T10:05:00Z"
    lookups:
      bad_domains:
        - {indicator: "bad.example.com."}
    events:
      - {_time: "2026-12-20T10:04:00Z", _type: "aws:route53resolver", query_name: "www.example.com.", srcaddr: "198.51.100.7"}
    expect: {alerts: 0}
```

Trailgrep can also mark events at ingest with the `threat_intel` transform step, and a rule
can then filter on the mark. That moves the cost to ingest and lets the rule run as a
stream. See [Threat intelligence](../transform/threat-intelligence.md).

## Which pattern to choose

| You want to hear about | Pattern |
|---|---|
| Something that should never happen | Single event |
| Something that is fine once and wrong in bulk | Threshold, grouped by who does it |
| Something that is fine for most and new for this one | New value |
| Something whose normal level differs from user to user | Baseline |
| Two or three weak signals about the same user or address | Correlation |
| Contact with a known bad address, domain or file | Threat-intel match |

## Limits

- A baseline rule runs its `let` query at every evaluation. A 30-day lookback evaluated
  every 5 minutes is 288 such queries a day. Keep the filter of the `let` query narrow,
  and prefer `every: 5m` or longer for these rules. A first-seen rule does not have this
  cost: it reads its history once.
- A first-seen rule remembers at most 50,000 combinations and at most 90 days. See
  [First-seen rules](first-seen-rules.md).
- A correlation rule needs its member rules to be loaded; a sync refuses a correlation
  rule that names a rule that does not exist.
- There is no built-in statistical model, such as a standard deviation over a seasonal
  profile. Baselines are what you write in the query.
- The examples use field names of the source as delivered. The rule packs use the
  normalized `ecs.` fields where a rule should cover several sources.
