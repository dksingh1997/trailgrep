---
title: Timestamps and event time
description: Understand how Trailgrep chooses the time of each event and fix events that land at the wrong time.
order: 40
---

# Timestamps and event time

Every event has a time in the reserved field `_time`. Time ranges, retention, detection
windows and charts all use it. Trailgrep reads the time from the event itself whenever it
can, and tells you when it could not.

## How the time is chosen

For each event Trailgrep takes the first of these that gives a time:

1. An `extract_timestamp` step in the index rule's `transforms`.
2. The source type's own timestamp fields, tried in order. For `aws:cloudtrail` that is
   `eventTime`.
3. The time of the event before it in the same file.
4. The time the file was last modified.

Steps 3 and 4 are fallbacks. They keep the event searchable near the right time, but they
are not the event's own time. The [preview](index-rules.md) names the choice for each
sample event in `timestamp.source`:

| `timestamp.source` | Meaning |
|---|---|
| `transform` | Set by an `extract_timestamp` step |
| `field` | Read from a field of the source type; `timestamp.field` names it |
| `previous_event` | No time in this event; it gets the time of the event before it |
| `file_modified` | No time in this event; it gets the time the file was last modified |

The preview counts fallbacks in `summary.missing_time` and adds a warning to each such
event.

## The shortest example

The `custom:json` source type tries the fields `timestamp`, `time`, `@timestamp`, `ts`,
`eventTime` and `date`. An event that keeps its time in another field falls back to the
file's time, and the preview says so:

```json
{
  "timestamp": {
    "value": "2026-12-24T04:12:23.540Z",
    "source": "file_modified",
    "field": null,
    "explanation": "No time in this event; it gets the time the file was last modified."
  },
  "warnings": [
    "No timestamp was found in this event. Add an extract_timestamp step that names the field holding the time, or searches by time will be imprecise."
  ]
}
```

Add one step that names the field:

```yaml
steps:
  - type: extract_timestamp
    fields: [occurred_at]
```

The preview of the same event, `{"occurred_at": "2026-12-20T11:40:00Z", "user": "alice"}`,
then reports:

```json
{
  "timestamp": {
    "value": "2026-12-20T11:40:00.000Z",
    "source": "transform",
    "field": null,
    "explanation": "Set by an extract_timestamp step."
  }
}
```

## What is read without a format

Without a `format` option, a value is read when it is one of these. The right column is
the result of running the parser on the value.

| Value | Stored as |
|---|---|
| `2026-12-20T11:40:00Z` (RFC 3339) | `2026-12-20T11:40:00.000Z` |
| `2026-12-20T11:40:00.123456+05:30` | `2026-12-20T06:10:00.123Z` |
| `2026-12-20 11:40:00` (a space, no offset) | `2026-12-20T11:40:00.000Z` |
| `Sun, 20 Dec 2026 11:40:00 +0000` (RFC 2822) | `2026-12-20T11:40:00.000Z` |
| `1797766800` (epoch seconds) | `2026-12-20T11:40:00.000Z` |
| `1797766800123` (epoch milliseconds) | `2026-12-20T11:40:00.123Z` |
| `"1797766800.5"` (epoch seconds as text) | `2026-12-20T11:40:00.500Z` |
| `1797766800123456` (epoch microseconds) | `2026-12-20T11:40:00.123Z` |
| `1797766800123456789` (epoch nanoseconds) | `2026-12-20T11:40:00.123Z` |
| `20/12/2026 11:40:00` | Not read. Give a `format` |
| `yesterday`, an empty string, `null` | Not read |

Times are stored in UTC with millisecond precision. A value without an offset is taken
as UTC unless you set `timezone`.

## Other layouts

Three options of `extract_timestamp` cover the rest:

```yaml
steps:
  - type: extract_timestamp
    fields: [when]
    format: "%d/%m/%Y %H:%M:%S"
    timezone: "+05:30"
```

With these options `20/12/2026 11:40:00` is stored as `2026-12-20T06:10:00.000Z`.

| Option | Use it when |
|---|---|
| `format` | The time has a fixed layout that is not on the list above. The value is a `strptime` format. Only this format is tried |
| `timezone` | The time has no offset and is not UTC. `UTC`, or an offset such as `+05:30` |
| `regex` | The time sits inside longer text. The pattern needs one capture group around the time |

A pattern picks the time out of a message:

```yaml
steps:
  - type: extract_timestamp
    fields: [message]
    regex: "at (\\S+)"
```

For the message `took 5ms at 2026-12-20T11:40:00Z ok` this stores
`2026-12-20T11:40:00.000Z`.

A format without a year, such as the classic syslog `%b %d %H:%M:%S`, gets the current
year. When that would put the time more than a day in the future, it gets the previous
year.

## Event time and ingest time

Trailgrep also stores `_ingest_time`, the moment the event was indexed. The difference
between the two is the ingest lag that [source health](source-health.md) reports. This
query lists events that arrived more than an hour after they happened:

```query
_index=aws-cloudtrail | eval lag_seconds = to_epoch(_ingest_time) - to_epoch(_time) | where lag_seconds > 3600 | table _time, _ingest_time, lag_seconds, _file
```

## Fix events at the wrong time

| What you see | Cause | Fix |
|---|---|---|
| All events of a file share one time | No time was found; the events fell back to the file's time | Add an `extract_timestamp` step that names the field |
| Events are hours off by a fixed amount | The source writes local time without an offset | Set `timezone` to the source's offset |
| Events from last December appear in the future | A format without a year | Nothing to do: the previous year is used when the time would be more than a day ahead. Older files need a format with a year |
| Day and month are swapped | The default reading is not used for `20/12/2026`; a wrong `format` was given | Correct `format` (`%d/%m/%Y` or `%m/%d/%Y`) |

A corrected rule applies to objects read after the change. Events already indexed keep
their time; index the files again into a new index to correct them.

## Limits

- Time zone names such as `Europe/Amsterdam` are not supported. Use an offset. A source
  that changes its offset twice a year for daylight saving needs its logs in UTC.
- Precision is one millisecond. Events inside the same millisecond have no defined
  order among themselves.
- Events from a pull collector and from HTTP push pass through the same rules, because
  both are written to files that an index rule reads.
