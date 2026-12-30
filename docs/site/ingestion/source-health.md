---
title: Source health
description: Read the health of each connection, learn how Trailgrep notices a source that went quiet or delivers wrong data, and get alerted when a source stops or its credential fails.
order: 120
---

# Source health

A detection rule cannot fire on logs that never arrived. Trailgrep therefore watches every
connection: when events last arrived, how late they are, how many records were bad,
whether the events that did arrive are right, and whether the credential still works.
Use source health to find a silent or a broken source before an investigation finds it
for you.

## The shortest example

```bash
curl http://127.0.0.1:8280/v1/connections/con_01ma9n5cg0rbn3crpam35ny47m/health \
  -H "Authorization: Bearer $API_KEY"
```

This answer is from a new pull connection in the server code. The hourly series and
the fields that repeat others are left out:

```json
{
  "connection_id": "con_01ma9n5cg0rbn3crpam35ny47m",
  "name": "Okta production",
  "source_type": "okta:system",
  "method": "pull",
  "status": "waiting",
  "reason": "Waiting for the first event from the vendor's API.",
  "warnings": [],
  "last_event_at": null,
  "last_arrival_at": null,
  "delay": null,
  "lag_p50_seconds": null,
  "lag_p95_seconds": null,
  "events_1h": 0,
  "events_24h": 0,
  "bytes_24h": 0,
  "bad_records_24h": 0,
  "quality": {
    "checked_1h": 0,
    "wrapped_json_1h": 0,
    "empty_ecs_1h": 0,
    "time_fallbacks_1h": 0,
    "failed_objects_24h": 0,
    "problems": [],
    "share_threshold": 0.05,
    "min_events": 20
  },
  "api_errors_24h": 0,
  "throttled_24h": 0,
  "expected_cadence": null,
  "expected_cadence_source": "learning",
  "quiet_after_seconds": null,
  "errors": {"consecutive": 0, "auth_failures": 0, "last_error": null},
  "credential": {"expires_at": null, "days_left": null, "expiring": false}
}
```

`GET /v1/health/sources` lists every connection with its status in one call, and
`GET /v1/connections` carries the same summary on each item.

## Statuses

The first condition in this table that holds decides the status.

| Status | When | Reason shown |
|---|---|---|
| `paused` | The connection was paused | "Paused. Nothing is collected until you resume it." |
| `failing` | The credentials were rejected 3 times in a row | "The credentials were rejected 3 times in a row." and the fix |
| `failing` | Any run failed 3 times in a row | The last error, "This has failed 3 times in a row." and the fix |
| `waiting` | No event has ever arrived, and no file was given up on | What the connection waits for |
| `quiet` | No arrival for longer than this source allows right now | "No events for 3 hours 40 minutes; this source usually sends one every 5 minutes" |
| `delayed` | The vendor is rate limiting the connection | "The vendor is rate limiting this connection. Collection continues in ..." |
| `delayed` | The last run failed, fewer than 3 times in a row | The last error and "Trailgrep is retrying." |
| `delayed` | New data was indexed later than this source allows, in two 15-minute windows in a row; see "Delay" | "New data is indexed about ... after it became available (95th percentile of the newest 15 minutes with data, and of the 15 minutes measured before them). Up to ... is normal for this source." |
| `warning` | Events arrive, and what arrives is wrong; see "Data that is wrong" | The count, the share and the newest example, such as "6 of the 101 events read in the last hour (5.9%) have no time that could be read, ..." |
| `healthy` | None of the above | "Events arriving as expected" |

A problem with the data that does not decide the status is still listed in `warnings`
and in `quality.problems`. A connection that is `quiet` and also gave up on a file says
both.

A push connection whose first events are stored and not indexed yet says "The first
events were received and are being indexed." In the rare case that the server stored
the events and could not write down that it received them, the connection goes on
saying that it waits for the first event until they are indexed; see "Errors of the
native endpoint" in [HTTP push](http-push.md). The events are stored all the same.

A file that the store did not hand out (an I/O error of the disk, a 503 of the bucket)
is not given up and is not counted in `failed_objects`. The run fails with an error
that names the file, and the connection reads the file again on its next runs; see
[Landed objects](landed-objects.md).

## What is measured

| Field | Meaning |
|---|---|
| `last_event_at` | The newest event time seen |
| `last_arrival_at` | When events last arrived, by the server's clock |
| `delay` | How long after new data became available it was indexed, for the newest 15 minutes that had any; `null` when nothing was measured in the last 24 hours. See "Delay" |
| `lag_p50_seconds`, `lag_p95_seconds` | The median and the 95th percentile of the same delay over the last 24 hours |
| `events_1h`, `events_24h`, `bytes_24h` | Volume |
| `bad_records_24h` | Records that could not be parsed; see [Formats](formats.md). The records themselves are in [Rejected records](rejected-records.md) |
| `quality` | Whether the events that were indexed are right; see "Data that is wrong" |
| `api_errors_24h`, `throttled_24h` | Failed and rate-limited calls of a pull collector |
| `errors.last_error` | The last failure with its `kind` (`auth`, `throttled`, `engine`, `config`, `other`), `message` and `fix` |
| `hourly` | One row per hour for the last 7 days: events, bytes, bad records, API errors, throttling |

Hourly rows are kept for four weeks. They feed the quiet-source rule below.

## Data that is wrong

A source can send events on time and still be broken. The events are indexed, the
volume looks normal, and no rule matches them because a field is missing or in the
wrong place. Trailgrep checks every event it reads for a connection and reports five
problems. Each one makes the connection `warning` instead of `healthy`.

| `kind` | What is wrong | A warning when |
|---|---|---|
| `stream_gap` | Records of a stream were never read or never indexed: the topic's retention removed them before Trailgrep read them, a record could not be decoded, or a file was lost and the topic no longer held its events | Any such case, in the last 24 hours |
| `failed_objects` | A file could not be read and was given up on after 3 attempts | Any file, in the last 24 hours |
| `wrapped_json` | The source type reads JSON, and the event carries its JSON document as text inside one field, such as `{"log": "{...}"}`. A log forwarder that was not told to parse the line does this | More than 5% of the events read in the last hour |
| `empty_ecs` | The source type fills `ecs`, and none of the fields it reads was found in the event, so `ecs` holds nothing but the constants of the source type | More than 5% of the events read in the last hour |
| `time_fallbacks` | No time could be read from the event. It got the time of the event before it, or of its file; see [Timestamps](timestamps.md) | More than 5% of the events read in the last hour |

The three shares are counted over the events read in the running clock hour and the
one before it, and only when at least 20 events were read in that time. Exactly 5% is
not a warning: 5 of 100 events is `healthy`, 6 of 101 is `warning`. The two numbers are
in every answer as `share_threshold` and `min_events`. They are not settings.

When several problems hold, the first in the order of the table is the `reason` and
the others are in `warnings`.

This is `status`, `reason` and `quality` of a push connection of the source type
`custom:json`. A forwarder posted 40 events, each with its JSON document as text in
the field `log`. It ran against the server code with an in-memory search engine:

```json
{
  "status": "warning",
  "reason": "40 of the 40 events read in the last hour (100%) carry their JSON document as text inside the field log, the way a log forwarder wraps a line, so the fields of custom:json cannot be searched or normalized. Send the document itself, or add a parse_json_fields step for that field.",
  "quality": {
    "checked_1h": 40,
    "wrapped_json_1h": 40,
    "empty_ecs_1h": 0,
    "time_fallbacks_1h": 0,
    "failed_objects_24h": 0,
    "problems": [
      {
        "kind": "wrapped_json",
        "count": 40,
        "of": 40,
        "share": 1.0,
        "window": "1h",
        "text": "40 of the 40 events read in the last hour (100%) carry their JSON document as text inside the field log, the way a log forwarder wraps a line, so the fields of custom:json cannot be searched or normalized. Send the document itself, or add a parse_json_fields step for that field.",
        "example": {"at": "2026-12-20T12:00:10Z", "file": null, "fields": ["log"]}
      }
    ],
    "share_threshold": 0.05,
    "min_events": 20
  }
}
```

| Field of `quality` | Meaning |
|---|---|
| `checked_1h` | Events read and checked in the window of the three shares |
| `wrapped_json_1h`, `empty_ecs_1h`, `time_fallbacks_1h` | How many of them had each problem |
| `failed_objects_24h` | Files given up on in the last 24 hours |
| `problems` | The problems that are above their threshold now. Each has `kind`, `count`, `of` and `share` (both `null` for `stream_gap` and `failed_objects`), `window` (`1h` or `24h`), `text` and `example` |
| `example` | The newest case: `at` is when it was read, `file` the key of the file, `fields` up to six field names of the event |

The reason and the example never hold a value of an event, and never a whole event.
An example names the fields of the event, at most six of them, and only names that
look like field names: a letter or `@` first, then letters, digits, `.`, `_` and `-`,
at most 24 characters. A name that could itself be data, such as an email address
used as a key, is left out. A file is named only for a bucket connection, for a file
that was given up on, and for a file of Trailgrep's own that was lost (`stream_gap`).
To see the events themselves, search for them, or read
[Rejected records](rejected-records.md) for a file that could not be read.

What to do about each:

- `stream_gap`: the `text` names the partition and the offsets, or the file, and says
  how many records are concerned. `count` adds up the cases of the last 24 hours; it is
  0 when the stream cannot say how many records it held, as after a topic was deleted
  and created again. The records are not in the stream any more, so Trailgrep cannot
  read them: send them again from where they came, if they are kept there. To stop it
  from happening again, keep records in the topic for longer than a reader can be
  paused or failing. The warning ends 24 hours after the last case.
- `failed_objects`: read the rejected records of the connection for the reason. A file
  that was given up on is not read again by itself. Fix the file or the rule, then
  start a [backfill](backfill.md) over its prefix.
- `wrapped_json`: have the sender post the document itself, or add a
  `parse_json_fields` step for the field that holds it; see
  [Transform steps](../transform/index.md). Once the step is in place the events
  read as right and the warning ends when the bad hour is out of the window.
- `empty_ecs`: the events are not of this source type, or they were reshaped on the
  way. Compare one event with the sample on the [source page](sources/index.md).
- `time_fallbacks`: add an `extract_timestamp` step that names the field with the
  time, or correct the source type.

`GET /v1/connections?status=warning` lists the connections in this state, and the
Connections page shows them under the ones that need attention.

## Delay

The delay of a connection answers one question: once the data was there to be read,
how long did Trailgrep take to index it? It is not the age of the events. A file of last
year's logs that you upload today and that is indexed a minute later has a delay of one
minute.

```json
{
  "p50": 41.2,
  "p95": 97.0,
  "measured_events": 1840,
  "window": "15m",
  "window_start": "2026-12-24T10:15:00Z",
  "basis": "object_modified",
  "expected_seconds": 900.0,
  "sustained": false
}
```

`p50` and `p95` are seconds. `basis` says what "became available" means for this
connection:

| `basis` | The clock starts at | Used for |
|---|---|---|
| `object_modified` | The last-modified time of the file | Bucket and folder connections |
| `vendor_publish` | The time the vendor says it published the record | Pull collectors whose records carry one: Google Workspace alerts, Sophos events and alerts |
| `event_time` | The event's own time plus the delay the vendor's API normally has | Other pull collectors |
| `received` | The moment the request or the message reached Trailgrep | HTTP push and stream connections |

Only data that arrived while the connection was running is measured. These are left
out, so none of them can make a source look late:

- events read by a backfill, whatever their age;
- the files a connection finds when it starts for the first time, and the newest file
  it reads then;
- events older than the connection, which a pull collector reads through its lookback;
- the demo data.

A connection is `delayed` for this reason only when the delay lasts and is more than
the source allows: the two newest 15-minute windows that had data both have a `p95`
above `expected_seconds`, and both began in the last three hours. `sustained` is that
test. One late window, such as the first one after a pause, changes the numbers and
not the status.

`expected_seconds` is 15 minutes, or the vendor's normal delivery delay when that is
longer. Trailgrep takes these from each vendor's public documentation, rounded:

| Source type | Normal delivery delay |
|---|---|
| `snowflake:access` | 3 hours |
| `snowflake:login`, `google:workspace` | 2 hours |
| `m365:audit` | 90 minutes |
| `snowflake:query` | 45 minutes |
| `entra:signin`, `entra:audit` | 15 minutes |
| Any other pull collector | 5 minutes |

Code that needs the figure for every connection at once, such as the Home page, calls
`delays()` on the connections service. It returns one entry per connection:

```python
[{"connection_id": "con_01ma9n5cg0rbn3crpam35ny47m", "name": "Okta production",
  "source_type": "okta:system", "method": "pull", "paused": False, "delayed": False,
  "delay": None}]
```

`delay` is the object above or `None`, and `delayed` is true only for a connection
that is not paused and whose delay is sustained.

## How a quiet source is found

A fixed threshold does not work: a firewall sends events every second, an HR system
once a day, and an office proxy is silent every night. Trailgrep learns each connection's
rhythm from its own hourly history.

- **Cadence.** The usual time between arrivals, learned from the hours in which events
  arrived.
- **Margin.** A silence is allowed to last the cadence plus four times the cadence, with
  the margin held between 15 minutes and 6 hours.
- **Daily and weekly cycle.** Trailgrep looks at the same point of the cycle in up to four
  earlier weeks. A silence that was normal at this hour before, such as a night or a
  weekend, is allowed again, with one hour of slack.
- **Learning.** During the first day after the first event, and while there is too
  little history, no connection is called quiet. `expected_cadence_source` shows
  `learning`, then `learned`.

`quiet_after_seconds` in the health answer is the silence allowed right now.

### Set the cadence yourself

For a source with a known schedule, set `expected_cadence` on the connection:

```json
{"expected_cadence": "15m"}
```

Send it with `PUT /v1/connections/{id}`. The connection is then `quiet` after 15 minutes
without an arrival, and `expected_cadence_source` shows `override`. The learned cycle is
not used. Send `null` to go back to learning.

## System detections

Three built-in rules turn health into detections, so that the people on call hear about
it through the same [sinks](../detections/sinks.md) as any other alert:

| Rule id | Name | Severity | Raised when |
|---|---|---|---|
| `system.source.quiet` | Source went quiet | medium | A connection becomes `quiet` |
| `system.source.auth-failed` | Source credentials rejected | high | Credentials were rejected 3 times in a row |
| `system.source.credential-expiring` | Source credential expires soon | low | `credential_expires_at` is 14 days away or less |

Each rule raises one detection for each episode: nothing more is raised while the
condition lasts, and the detection is resolved when the condition ends. That also holds
when more than one Trailgrep process works on the data directory, and when a request
pauses, resumes or rotates a connection at the moment its health is checked. The
episode is written down in the data directory before its detection is sent, by one
check, and every other check finds it there. A detection that could not be handed over
stays with the episode and is offered again a minute later under the same id, by
another process when the first one has stopped. The detections are stored in the
`_detections` index:

```query
_index=_detections rule_id=system.source.* | table _time, rule_id, severity, status, title
```

Set `credential_expires_at` when you create a connection with a token that expires.
Trailgrep cannot read the expiry from most vendors.

## Health of ingest as a whole

Source health is one part of the server's own health. `GET /v1/health/ingest` reports
the ingest backlog and `GET /v1/health/engine` the search engine. See
[Health and self-monitoring](../operations/health.md).

## Limits

- Quiet detection needs history. A source connected today can go silent tomorrow morning
  without a `quiet` status if it has not yet shown a full daily cycle; set
  `expected_cadence` for sources you cannot afford to lose.
- For a pull collector whose records carry no publish time, the delay is measured
  against the event's own time less the vendor's normal delivery delay. A source with
  wrong clocks or a wrong time zone then shows a delay that is not real; see
  [Timestamps](timestamps.md). The table of normal delivery delays is approximate.
- A bucket connection that reads from a queue of notifications looks up the
  last-modified time of at most five files per poll, so its delay is measured on a
  sample of the files. The notification time itself is not used yet.
- A delay is measured when a file or a batch has been indexed. Data that is not being
  read at all shows up as `quiet` or `failing`, not as a growing delay.
- `quiet` means no events arrived. A source that still sends some events but lost one of
  its feeds, such as one region of many, is not found by this rule. Use a detection rule
  on the expected values for that.
- The checks behind `warning` look at the shape of an event, not at its content. An
  event with a readable time and the fields of its source type counts as right, even
  when the values are wrong.
- Only events read while the connection runs are checked. Events read by a backfill
  are not, so a backfill of old, badly shaped files does not turn a connection to
  `warning`.
- A source whose events have no time field at all, such as lines of plain text read
  as `custom:text` without an `extract_timestamp` step, stays `warning` for as long as
  it sends. That is on purpose: its events carry the time of their file, not a time
  of their own.
- `wrapped_json` is looked for in twelve field names that forwarders use: `log`,
  `message`, `msg`, `event`, `data`, `payload`, `body`, `record`, `raw`, `line`, `text`
  and `json`. A document wrapped in a field of another name is reported as `empty_ecs`
  when the source type fills `ecs`, and is not reported for a source type that does
  not.
- There is no system detection for `warning` yet. It shows in the health answers, in
  `GET /v1/health/sources` and on the Connections and Home pages.
- The help text of `trailgrep connections list --status` does not name `warning` yet.
- Health is computed by the server process. If the server is down, nothing is raised;
  monitor `GET /healthz` from outside.
