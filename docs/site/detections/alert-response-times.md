---
title: Alert response times
description: Set how fast alerts of each severity must be acknowledged and resolved, see which alerts are late or about to be, and measure how the team answers.
order: 52
---

# Alert response times

Trailgrep stamps when an alert was opened, first acknowledged and first resolved. From
those it tells you, for each alert, when it is due and whether it is late, and for a
period, how long alerts waited and how many met their target.

## The shortest example

```bash
curl -s -H "Authorization: Bearer $API_KEY" \
  "http://127.0.0.1:8280/v1/alerts/metrics"
```

The answer covers the alerts opened in the last 30 days. This one is from the server
code with four alerts of severity high, five hours after they were opened: one was
acknowledged after ten minutes and closed after three hours, one was acknowledged after
two hours, two were not touched. `groups` and `sla_targets` are left out:

```json
{
  "start": "2026-11-20T15:12:00.000Z",
  "end": "2026-12-20T15:12:00.000Z",
  "now": "2026-12-20T15:12:00.000Z",
  "group_by": "severity",
  "totals": {
    "opened": 4,
    "acknowledged": 2,
    "resolved": 1,
    "reopened": 0,
    "open": 3,
    "sla": {
      "acknowledge": {"met": 1, "breached": 3, "pending": 0, "no_target": 0, "met_percent": 25.0},
      "resolve": {"met": 1, "breached": 0, "pending": 3, "no_target": 0, "met_percent": 100.0}
    },
    "open_by_age": {"under_1h": 0, "1h_to_4h": 0, "4h_to_1d": 3, "1d_to_7d": 0, "over_7d": 0},
    "time_to_acknowledge": {"count": 2, "median_seconds": 3900, "p90_seconds": 6540, "mean_seconds": 3900},
    "time_to_resolve": {"count": 1, "median_seconds": 10800, "p90_seconds": 10800, "mean_seconds": 10800}
  },
  "age_buckets": ["under_1h", "1h_to_4h", "4h_to_1d", "1d_to_7d", "over_7d"],
  "problems": []
}
```

## Targets

A target says how long an alert of a severity may wait. These are the defaults:

| Severity | Acknowledge within | Resolve within |
|---|---|---|
| `critical` | 15 minutes | 4 hours |
| `high` | 1 hour | 1 day |
| `medium` | 4 hours | 3 days |
| `low` | 1 day | 7 days |
| `info` | no target | no target |

`GET /v1/alerts/sla` shows the targets in force and the defaults. It needs
`alerts:read`. Change them with `PUT /v1/alerts/sla`, which needs `settings:write` and
is written to the audit log as `alert_sla.update`:

```bash
curl -X PUT http://127.0.0.1:8280/v1/alerts/sla \
  -H "Authorization: Bearer $API_KEY" -H "Content-Type: application/json" \
  -d '{"value": {"critical": {"acknowledge": "10m"}, "low": null}}'
```

```json
{
  "targets": {
    "critical": {"acknowledge": "10m", "acknowledge_seconds": 600, "resolve": "4h", "resolve_seconds": 14400},
    "high": {"acknowledge": "1h", "acknowledge_seconds": 3600, "resolve": "1d", "resolve_seconds": 86400},
    "medium": {"acknowledge": "4h", "acknowledge_seconds": 14400, "resolve": "3d", "resolve_seconds": 259200},
    "low": {"acknowledge": null, "acknowledge_seconds": null, "resolve": null, "resolve_seconds": null}
  },
  "at_risk_share": 0.75,
  "problems": [],
  "version": 1
}
```

`version` is the version of the stored targets; it is 0 while nothing is stored and the
defaults apply. Send it back with the change, as `{"value": ..., "version": 1}`, and
the targets are stored only while they are still at that version. When someone else
saved or reset them after you read them, the answer is 409 `version_conflict`, nothing
is stored, and you read the targets again before you change them. Without `version`
the targets replace whatever is there. The console sends the version it read, so the
second of two people who save the form at the same moment is told, and sees what the
first one saved.

- What you do not name keeps its default. In the example, critical alerts keep the
  4 hours to resolve, and high and medium are unchanged.
- `null` for a severity, or for one of its two targets, means no target.
- A value is a duration such as `15m`, `4h` or `3d`, or a number of seconds, at most
  366 days. Anything else is refused with the code `invalid_alert_sla` and the name of
  the field, for example `critical.acknowledge`.
- The answer also carries `defaults`, in the same shape as `targets`.

Targets apply to every alert at the moment you look, including the ones opened before
the change.

## One alert

Every alert, in the list and on its own, carries `sla`:

```json
{
  "breached": true,
  "at_risk": false,
  "acknowledge_due_at": "2026-12-20T11:12:00.000Z",
  "acknowledge_breached": true,
  "acknowledge_seconds": 7200,
  "resolve_due_at": "2026-12-21T10:12:00.000Z",
  "resolve_breached": false,
  "resolve_seconds": null
}
```

| Field | Meaning |
|---|---|
| `acknowledge_due_at`, `resolve_due_at` | When each is due. `null` without a target |
| `acknowledge_seconds`, `resolve_seconds` | How long each took. `null` while it has not happened |
| `acknowledge_breached`, `resolve_breached` | It happened after it was due, or has not happened and is past due |
| `breached` | One of the two is breached |
| `at_risk` | Nothing is breached, and for a target that is still open more than three quarters of the time is gone |

`GET /v1/alerts?sla=breached` lists the alerts that are late and
`GET /v1/alerts?sla=at_risk` the ones that are about to be. The filter combines with
the other filters of the list.

## How the time is counted

- The clock starts when the alert was opened. For an alert opened from
  [a check of past data](retro-hunt.md) that is the moment of the check, not the time
  of the old events.
- `acknowledged_at` and `resolved_at` are stamped the first time each happens. They are
  kept when the alert is reopened, so a target that was met stays met. `reopened_count`
  says how often that happened.
- An alert that is closed without being acknowledged first counts as acknowledged at
  that moment.

## The metrics

`GET /v1/alerts/metrics` needs `alerts:read`.

| Parameter | Meaning |
|---|---|
| `start`, `end` | Count the alerts opened in this range. Default: the last 30 days |
| `group_by` | `severity` (the default), `rule`, `assignee` or `source_type` |

`totals` holds the numbers for all alerts, and `groups` the same numbers for each value
of `group_by`, with `key` and, for a rule, its name as `label`.

| Field | Meaning |
|---|---|
| `opened`, `acknowledged`, `resolved`, `reopened` | Of the alerts opened in the range: how many there are, and how many were acknowledged, resolved, and reopened at least once |
| `time_to_acknowledge`, `time_to_resolve` | Median, 90th percentile and mean, in seconds, over the alerts where it happened |
| `sla.acknowledge`, `sla.resolve` | Alerts that met the target, breached it, are still inside it (`pending`) or have none. `met_percent` is met out of met and breached |
| `open`, `open_by_age` | Alerts that are open now, whenever they were opened, by how long they have been open |
| `sla_targets` | The targets the numbers were made with |
| `problems` | Why a stored target value is not used. The defaults then apply |

Only the alerts you may see are counted. With a role that is limited to some indexes,
the numbers are those of the alerts made from those indexes, as in the alert list.

## Limits

- Trailgrep does not raise anything by itself when an alert passes its target. Poll
  `GET /v1/alerts?sla=breached`, or put the list on a wall.
- Targets are per severity. There are none per rule, per source or per assignee, and no
  business hours: the clock runs at night and at the weekend.
- `PUT /v1/settings/alert_sla` stores a value without checking it. A value that cannot
  be read is not used, the defaults apply, and `problems` says why. Use
  `PUT /v1/alerts/sla`, which checks first.
- The web app does not show the targets or the metrics yet.
- An alert that was closed before `resolved_at` was stamped counts as resolved when it
  was closed. If it had been closed and reopened before that, the first close is not
  known and the last one is used.
