---
title: Deduplication and alert grouping
description: Control how many alerts a rule opens with group_by and dedup, so that one incident is one alert and a second incident is not hidden.
order: 40
---

# Deduplication and alert grouping

A rule that is evaluated every minute over a 15-minute window sees the same events 15
times. Without care, one burst of failed sign-ins would open 15 alerts. Two fields of a
rule decide how detections become alerts:

- `group_by` splits one evaluation into several detections, one for each value.
- `dedup` joins detections over time: after one alert for a group, the next ones inside
  the period are suppressed.

## The shortest example

```yaml
group_by: [client.ipAddress]
dedup: 1h
```

With these two lines a rule opens one alert for each address, and no second alert for
the same address for one hour.

A [backtest](testing-rules.md) of such a rule over one hour of data from the server
code shows both at work. Four failed sign-ins from one address were inside the window
of six evaluations. One opened an alert and five were suppressed:

```json
{
  "evaluations": 9,
  "alerts": 1,
  "suppressed": 5,
  "groups": [
    {"group": {"client.ipAddress": "203.0.113.80"}, "alerts": 1, "suppressed": 5}
  ],
  "notes": [
    "5 more evaluation(s) matched inside the dedup period of 1h and would not have raised an alert."
  ]
}
```

## Grouping

After the query ran, its result rows are grouped by the `group_by` fields. Each distinct
combination of values is one detection.

| Rule | Result | Detections in one evaluation |
|---|---|---|
| A filter, no `group_by` | The matching events | One, with the count of events |
| A filter, `group_by: [recipientAccountId]` | The matching events | One for each account |
| `stats count() by client.ipAddress` then `where`, `group_by: [client.ipAddress]` | One row for each address over the limit | One for each of those addresses |
| `stats count()` then `where`, no `group_by` | One row | One |
| `group_by: [user, region]` | | One for each pair. The group value is written `alice|ap-southeast-2` |

Choose the group so that one detection is one thing for a person to look at. Group by
the actor for behavior of a user, by the address for behavior of a network source, by
the resource for changes to something. A rule without `group_by` tells you that
something happened and makes you search for who.

The group is also what links alerts to [entities](../triage/entities.md): a group field
that holds a user, address or host becomes the alert's entity.

## Dedup

For each detection, Trailgrep looks for an earlier detection of the same rule and the same
group that was not suppressed. If one exists inside the `dedup` period, the new
detection is recorded with `suppressed: true`. It opens no alert and is not delivered.

- The dedup key is the rule id plus the group values. Two groups never suppress each
  other.
- The period starts at the last detection that was not suppressed. A suppressed
  detection does not extend it. With `dedup: 1h`, a condition that lasts all day opens
  an alert about once an hour.
- `dedup` defaults to the rule's `window`.
- Suppressed detections are still recorded and searchable, and they still count for
  correlation rules.

### Choose the period

| Situation | `dedup` |
|---|---|
| Each occurrence needs a person, such as a root sign-in | Short: the window, or a few minutes |
| A condition that persists, such as a public bucket | Long: `1d`, so that you get one reminder a day |
| A burst that belongs to one incident, such as password guessing | About the length of an incident: `1h` to `6h` |

To see what dedup is hiding:

```query
_index=_detections suppressed=true | stats count() as repeats by rule_id | sort -repeats
```

A high count for a rule means its condition keeps recurring. Decide whether that should
be one long-running alert (raise `dedup`) or whether the rule needs an
[exception](tuning-and-exceptions.md).

## The same window is never recorded twice

Each detection has an id that is a hash of the rule id, the group values and the
evaluation time. Evaluating the same window again, after a restart or because a late
event changed a bucket, gives the same id and does not record a second detection. This
is separate from `dedup`: it prevents copies of one detection, while `dedup` suppresses
later detections of the same condition.

## Alerts, cases and sinks

Dedup works on detections. Two more places reduce repetition after that:

- **Sinks** can collect alerts into a digest and limit their rate. An incident
  management sink can reuse one incident for repeated alerts of the same group. See
  [Sinks](sinks.md).
- **Cases** collect several alerts that belong to one investigation, also across rules.
  See [Cases](../triage/cases.md).

There is no automatic merging of alerts from different rules into one alert. Use a
correlation rule to raise one stronger alert from several weak ones; see
[Rule types](rule-types.md).

## Limits

- Dedup is by exact group value. `Alice@example.com` and `alice@example.com` are two
  groups. Normalize the value at ingest, or group by a normalized field such as
  `ecs.user.email`.
- A rule without `group_by` has one dedup key for everything. While it is inside its
  dedup period, a second, unrelated occurrence is suppressed too. Give such rules a
  group or a short `dedup`.
- A suppressed detection does not update the open alert. The alert shows the count and
  samples of the detection that opened it.
- Closing an alert does not reset dedup. A condition that recurs inside the period after
  the alert was closed is still suppressed.
