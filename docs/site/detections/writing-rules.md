---
title: Writing a rule
description: Write a detection rule file, field by field, and save it through the API or from a repository.
order: 5
---

# Writing a rule

A detection rule is one YAML document. It says what to look for (`query`), how far back
and how often (`window`, `every`), how to split the result into alerts (`group_by`,
`dedup`), and what the alert says (`alert`). This page describes every field. For the
patterns you can build with them, see [Rule types](rule-types.md).

## The shortest example

```yaml
id: docs.aws.cloudtrail-logging-stopped
name: CloudTrail logging stopped
severity: high
query: _type=aws:cloudtrail eventName=StopLogging
```

`id`, `name`, `severity` and `query` are required. Everything else has a default: the
rule looks at the last 5 minutes, every minute, raises one alert for all matches
together, and stays silent for 5 minutes after it fired.

## A complete example

This rule uses most fields. It passes the rule checker with both of its tests.

```yaml
id: docs.aws.access-key-created-for-another-user
name: AWS access key created for another user
description: >
  An IAM user created an access key for a different user. An attacker who holds one
  account does this to keep access through a second one.
severity: high
status: staging
query: |
  _type=aws:cloudtrail eventName=CreateAccessKey requestParameters.userName=*
  | where requestParameters.userName != userIdentity.userName
window: 10m
every: 1m
group_by: [requestParameters.userName]
dedup: 1h
tags: [attack.persistence, attack.t1098.001]
sinks: [secops-slack]
alert:
  title: "{{ userIdentity.userName }} created an access key for {{ requestParameters.userName }}"
  fields:
    - {label: Actor, value: "{{ userIdentity.userName }}"}
    - {label: Key owner, value: "{{ requestParameters.userName }}"}
    - {label: Source address, value: "{{ sourceIPAddress }}"}
  runbook: https://wiki.example.com/runbooks/iam-access-key
data_sources: ["aws:cloudtrail"]
false_positives:
  - "An administrator who creates keys for service users during onboarding."
investigation:
  - "What the new key did: _type=aws:cloudtrail userIdentity.accessKeyId=<key id> | stats count() by eventName"
response:
  - "Deactivate the key in IAM until the actor confirms the change."
references:
  - https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateAccessKey.html
author: Security engineering
license: Apache-2.0
version: 1
tests:
  - name: fires when the key is for someone else
    now: "2026-12-20T10:10:00Z"
    events:
      - {_time: "2026-12-20T10:05:00Z", _type: "aws:cloudtrail", eventName: CreateAccessKey,
         userIdentity: {userName: mallory}, requestParameters: {userName: alice},
         sourceIPAddress: "203.0.113.80"}
    expect: {alerts: 1, groups: [alice]}
  - name: quiet when a user makes their own key
    now: "2026-12-20T10:10:00Z"
    events:
      - {_time: "2026-12-20T10:05:00Z", _type: "aws:cloudtrail", eventName: CreateAccessKey,
         userIdentity: {userName: alice}, requestParameters: {userName: alice},
         sourceIPAddress: "198.51.100.7"}
    expect: {alerts: 0}
```

## Fields

### Identity

| Field | Required | Meaning |
|---|---|---|
| `id` | yes | The rule's permanent name. 3 to 121 characters: lowercase letters, digits, dot, dash and underscore, starting with a letter or digit. Dots make a namespace: `aws.iam.access-key-created` |
| `name` | yes | One line of at most 128 characters, shown in lists and alerts |
| `description` | no | What the rule finds and why it matters |
| `severity` | yes | `info`, `low`, `medium`, `high` or `critical` |
| `status` | no | `active` (default), `staging` or `paused`. A caller without `rules:promote` cannot save an `active` rule; see [Staging and promotion](staging-and-promotion.md) |

### What to look for

| Field | Default | Meaning |
|---|---|---|
| `query` | required | A query in the [query language](../query/index.md). The rule fires when the query returns at least one row |
| `window` | `5m` | How far back each evaluation looks. At most `30d` |
| `every` | `1m`, or `window` when that is shorter | How often the rule is evaluated. Not longer than `window` |

Durations are a whole number and a unit: `30s`, `5m`, `1h`, `7d`.

A query that is only a filter returns the matching events, and the rule fires when
there is at least one. A query that ends in `stats` returns one row per group; add a
`where` after it to set a threshold. The [rule types](rule-types.md) show both.

Start the query with the source type, `_type=aws:cloudtrail`, not with an index.
A rule that names `_index` cannot be matched against events while they are ingested, and
it stops working when someone routes the source to another index. See
[Streaming and scheduled evaluation](streaming-and-scheduled.md).

### How alerts are split and repeated

| Field | Default | Meaning |
|---|---|---|
| `group_by` | none | A list of fields. Each distinct combination of their values among the result rows is its own detection. Without it, one evaluation gives at most one detection |
| `dedup` | the value of `window` | After a detection for a group, later detections for the same group inside this period are recorded as suppressed and alert nobody |

`group_by` fields must be columns of the result. After `stats ... by client.ipAddress`
the result has the column `client.ipAddress`; a field that `stats` did not keep is gone.
See [Deduplication and alert grouping](deduplication.md).

### The alert

| Field | Meaning |
|---|---|
| `alert.title` | One line with `{{ field }}` placeholders, filled from the matching event or result row |
| `alert.fields` | A list of `{label, value}` pairs shown under the title. Values take placeholders |
| `alert.runbook` | A URL, as text |
| `sinks` | Names of the sinks that receive this rule's alerts. Without it, the routing rules of each sink decide |

Without an `alert` block the title is the rule's name. Templates, filters and per-sink
text are described in [Alert formatting](alert-formatting.md); sinks and routing in
[Sinks](sinks.md).

### Classification

| Field | Meaning |
|---|---|
| `tags` | A list of text labels. Tags that start with `attack.` must be an ATT&CK tactic (`attack.persistence`) or technique (`attack.t1098.001`) and feed the [coverage report](attack-coverage.md) |
| `data_sources` | The source types the rule needs, such as `["aws:cloudtrail"]`. Shown in the catalog and in rule packs |
| `pack` | The id of the rule pack the rule belongs to |
| `version` | A number or text you raise when the rule changes |
| `author`, `license` | Free text |
| `origin` | Where the rule came from, for example an imported Sigma rule |

### Help for the person on call

| Field | Meaning |
|---|---|
| `false_positives` | A list of known harmless causes |
| `investigation` | A list of first steps, usually queries to run |
| `response` | A list of actions to take when the alert is real |
| `references` | A list of URLs |

These four are kept with the rule for the person who works its alerts. They do not
change what the rule detects.

### Tests

`tests` is a list. Each test has a `name`, a `now`, a list of `events` and what to
`expect`. See [Testing rules](testing-rules.md).

### Correlation rules

A rule with `type: correlation` reads the detections of other rules instead of logs. It
has no `query` and no `group_by`.

| Field | Default | Meaning |
|---|---|---|
| `type` | | `correlation` |
| `entity` | required | The field whose value the member detections must share, such as `client.ipAddress` |
| `within` | `30m` | The time span the member detections must fall in. At most `30d` |
| `sequence` | | Two or more rule ids. Fires when each rule has a detection, in this order |
| `all_of` | | Two or more rule ids. Fires when each rule has a detection, in any order |
| `any_of` | | `{count: 2, rules: [...]}`. Fires when at least `count` of the rules have a detection |

Exactly one of `sequence`, `all_of` and `any_of` is given. An entry is a rule id, or
several joined by `|` (`"a | b"`): any one of them satisfies the entry. A correlation
rule cannot name itself. [Rule types](rule-types.md) has a worked example.

### First-seen rules

A rule with `fields` raises an alert the first time a value is seen. Its `query` is a
filter without pipe stages, and it has no `group_by` of its own.

| Field | Default | Meaning |
|---|---|---|
| `type` | | `new_value`. May be left out when `fields` is there |
| `fields` | required | The fields whose value, or combination of values, must be new |
| `scope` | none | The fields the value must be new for, such as the user. Without it the value must be new for everybody |
| `baseline` | `30d` | How long a value stays known after it was last seen. At most `90d` |
| `learning` | `7d` | How much history there must be before the rule raises anything. Not longer than `baseline` |

`fields` and `scope` name at most four fields together. See
[First-seen rules](first-seen-rules.md) for the three shapes and what the alert carries.

## Fields the server adds

When you read a rule from the API it carries more fields: `created_at`, `updated_at`,
`created_by`, `updated_by`, `managed_by`, `sync_path`, `promoted_at`, `promoted_by`,
`mode`, `plan`, `stats`, `error` and `kind`. They describe the stored rule. You can leave
them in a file you send back; they are dropped before the rule is checked. Any other
unknown key is an error:

```text
ERROR bad.yaml: `extra_key`: is not a rule key
```

## Save a rule

Send the YAML as it is, or wrapped in JSON as `{"yaml": "<text>"}`, or the rule as a
JSON object:

```bash
curl -X POST http://127.0.0.1:8280/v1/rules \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/yaml" \
  --data-binary @rules/aws/access-key-created-for-another-user.yaml
```

The answer is the stored rule with what the server worked out about it. These lines are
from the answer to a rule that counts failed sign-ins, created in the server code:

```json
{
  "id": "docs.okta.failed-sign-ins-by-address",
  "status": "staging",
  "type": "threshold",
  "source_types": ["okta:system"],
  "techniques": ["T1110.003"],
  "tactics": ["Credential Access"],
  "mode": "stream",
  "mode_reason": "stream shape: filter, mergeable stats",
  "schedule": "every 1m",
  "hits_7d": 0,
  "last_fired_at": null
}
```

`POST /v1/rules/validate` checks a rule without saving it and returns every problem at
once:

```json
{
  "valid": false,
  "errors": [
    {"field": "severity", "message": "must be one of info, low, medium, high, critical"},
    {"field": "query", "message": "does not parse: expected a stage name after `|`, found the end of the query (at character 19)"},
    {"field": "window", "message": "must be a duration such as 30s, 5m, 1h or 7d, not '5x'"}
  ],
  "plan": null,
  "rule": null
}
```

`PUT /v1/rules/{id}` replaces a rule and `DELETE /v1/rules/{id}` removes it. To manage
many rules, sync a repository instead; see [Detection as code](detection-as-code.md).

## Rule files in a folder

A file holds one rule. Files end in `.yaml` or `.yml`. Files whose name starts with `_`
or `pack.`, and folders whose name starts with `.` or `_`, are not read as rules, so a
CI workflow or a pack description can live next to them.

## Limits

- One file is one rule. A YAML file with several documents is not accepted.
- `window` and `within` are at most 30 days.
- A rule cannot call out to another system. To act on an alert, use a
  [sink](sinks.md).
- Field names in `group_by` and in placeholders are the names of the result columns.
  The checker does not know your data, so a misspelled field is found by a test, not by
  validation. Write at least one test that expects an alert.
