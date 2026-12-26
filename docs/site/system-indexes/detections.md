---
title: The _detections index
description: Measure your detection rules by querying every detection they produced, including the suppressed ones.
order: 30
---

# The `_detections` index

`_detections` holds one event for every time a detection rule fired. Use it to see which
rules are noisy, how a rule in staging would have behaved, how long detections take, and
what fired for one user or host over a long period.

Reading it needs the `alerts:read` permission and a data scope that is not limited. A
caller whose role limits indexes, rows or fields cannot search this index and reads
alerts through the alert list instead; see [Data scope](../admin/data-scope.md).

An alert is the thing you work on: it has a state, an assignee and notes, and it lives
in the metadata store. A detection is the record that the rule matched. It never changes
after it is written.

## The shortest example

Which rules fire the most?

```query
_index=_detections | stats count() by rule_id, severity | sort -count
```

On a test workspace with three detections this returned:

```text
rule_id                                    severity  count
aws.iam.access-key-created-for-another-user  high      2
okta.mfa.reset                             medium    1
```

> **Note** This query and the others on this page were run against the in-memory test
> engine, with the index addressed by its engine name `detections`, on detections written
> by hand in the documented shape. They were not run against a live server, and not on
> detections produced by the detection engine. The rule ids in the output are the ones
> those hand-written detections carry. They are not ids of shipped rules.

## What an event looks like

```json
{
  "_time": "2026-12-24T10:05:00Z",
  "_type": "trailgrep:detection",
  "_id": "6d5722ef1c590ab2",
  "detection_id": "d_example",
  "rule_id": "aws.iam.access-key-created-for-another-user",
  "rule_name": "IAM access key created for another user",
  "severity": "high",
  "status": "active",
  "tags": ["attack.t1098.001"],
  "group": {
    "userIdentity.arn": "arn:aws:iam::111122223333:user/alice"
  },
  "window_start": "2026-12-24T10:00:00.000Z",
  "window_end": "2026-12-24T10:05:00.000Z",
  "count": 1,
  "title": "Access key created for deploy-bot",
  "mode": "stream",
  "latency_ms": 840
}
```

## Fields

| Field | Meaning |
|---|---|
| `_time` | When the detection was made, in UTC |
| `_type` | Always `trailgrep:detection` |
| `_id` | Derived from `detection_id`. The same detection always has the same `_id` |
| `detection_id` | The ID of the detection |
| `rule_id`, `rule_name` | The rule that fired |
| `severity` | `info`, `low`, `medium`, `high` or `critical` |
| `status` | The status of the rule when it fired: `active` or `staging` |
| `tags` | The rule's tags, such as MITRE ATT&CK technique IDs |
| `group` | The values of the rule's `group_by` fields for this detection |
| `window_start`, `window_end` | The time window the rule looked at |
| `count` | How many events matched in the window |
| `title` | The alert title, with the rule's placeholders filled in |
| `fields` | The labeled values the rule chose to show, as a list of `label` and `value` |
| `samples` | The first matching events, at most 5 |
| `mode` | How the rule ran: `stream` (events are tested as they arrive), `scheduled` (a query on a timer) or `correlation` |
| `latency_ms` | Milliseconds from the newest matching event being ingested to the detection |
| `suppressed` | `true` when the detection fell inside the rule's dedup period and was not delivered |

Trailgrep writes the detection as the detection engine produced it. It adds `_id` and
`_ingest_time`, leaves out fields that are null, and keeps at most 5 samples.

## Useful queries

The high severity detections, newest first:

```query
_index=_detections severity=high | table _time, rule_id, title, count, mode
```

How long detections take, per rule:

```query
_index=_detections | stats count() as detections, avg(latency_ms) as avg_ms, max(latency_ms) as max_ms by rule_id, mode
```

Detections that were suppressed by dedup. A high number means the rule keeps firing for
the same group:

```query
_index=_detections suppressed=true | stats count() by rule_id
```

What a rule in staging would have sent:

```query
_index=_detections status=staging | stats count() by rule_id
```

Detections per day by severity:

```query
_index=_detections | timechart span=1d count() by severity
```

Everything that fired for one identity:

```query
_index=_detections group.userIdentity.arn="arn:aws:iam::111122223333:user/alice" | table _time, rule_id, title
```

## Limits

- **Detections are buffered in memory before they are written.** If the search engine is
  unreachable for long enough to fill the buffer, the oldest buffered detections are
  dropped from this index and the loss is reported in `_audit`. See
  [Built-in indexes](index.md). Alerts are kept separately by the detection engine and do
  not depend on this index.
- **A detection is at most 256 KB.** A larger one keeps one sample, has its long text
  shortened and is marked `truncated: true`.
- **`group` and `samples` hold your own field names.** A field such as
  `group.userIdentity.arn` exists only for rules that group by it.
- **Not tested end to end.** Writing detections, stable IDs and the size limit are covered
  by unit tests. The path from a rule firing in the detection engine to an event in this
  index was not tested here.
