---
title: HTTP push
description: Send events to Trailgrep over HTTP from your own code, a log shipper or any sender that speaks the Splunk HEC protocol.
order: 60
---

# HTTP push

A push connection gives you a URL and a token. Anything that can make an HTTP POST can
send events to it. Use push for applications you write, for log shippers such as Fluent
Bit and Vector, and for products that can only deliver to a webhook or to a Splunk HTTP
Event Collector (HEC).

## The shortest example

Create the connection:

```bash
curl -X POST http://127.0.0.1:8280/v1/connections \
  -H "Authorization: Bearer $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"source_type": "custom:json", "method": "push", "name": "App audit events", "index": "app-audit"}'
```

The answer holds a `receiver` with the URL, the token and ready-made settings for
common senders:

```json
{
  "id": "con_01ma9n5cg0bef37mz738efvxj7",
  "status": "waiting",
  "reason": "Waiting for the first event. Send one with the sender settings shown for this connection.",
  "index": "app-audit",
  "interval": "10s",
  "receiver": {
    "url": "http://127.0.0.1:8280/v1/collect/http/cr_01ma9n5cg029tnnqh2k267vgx3",
    "hec_url": "http://127.0.0.1:8280/services/collector/event",
    "hec_raw_url": "http://127.0.0.1:8280/services/collector/raw",
    "token_included": true,
    "limits": {"max_body_bytes": 33554432, "max_events": 50000, "max_event_bytes": 1048576}
  }
}
```

The token starts with `trailgrep_push_`. It is shown in this one answer and never again;
Trailgrep keeps only a SHA-256 hash of it. The answer is shortened here: `receiver.senders`
holds the settings for curl, Fluent Bit, Vector, a generic webhook and HEC senders with
your URL and token filled in, and `receiver.senders.curl.text` is a ready command that
sends one test event. `first_event` in the same answer says when to expect it: within
30 seconds of the first request the sender makes.

Send events, one JSON object per line:

```bash
curl -X POST http://127.0.0.1:8280/v1/collect/http/cr_01ma9n5cg029tnnqh2k267vgx3 \
  -H "Authorization: Bearer $PUSH_TOKEN" \
  -H "Content-Type: application/x-ndjson" \
  --data-binary @events.ndjson
```

A body of two good lines and one broken line answers 200:

```json
{
  "accepted": 2,
  "rejected": 1,
  "received": 3,
  "errors": [{"item": 3, "error": "not valid JSON"}],
  "connection_id": "con_01ma9n5cg0bef37mz738efvxj7"
}
```

The requests above were sent to the server code in a test harness, not over a network.
Ten seconds later, at the connection's next run, the two events were searchable:

```query
_index=app-audit | sort _time | table _time, user, action
```

## A vendor that posts to a webhook

Some source types connect by push because the vendor sends its events itself, for
example `notion:audit`. `GET /v1/sources/{id}` lists what to set up at the vendor, and
its `request` needs no field: Trailgrep makes the endpoint and the token. To see how an
event will parse before the vendor sends one, paste a sample into
`POST /v1/connections/preview`:

```json
{
  "source_type": "notion:audit",
  "method": "push",
  "name": "Notion",
  "samples": [
    {"id": "evt-1", "timestamp": "2026-12-20T11:58:00.000Z", "workspace_id": "ws-1",
     "type": "page.viewed", "ip_address": "198.51.100.7",
     "actor": {"id": "u-1", "type": "person", "person": {"email": "alice@example.com"}}}
  ]
}
```

The answer, shortened, from the server code:

```json
{
  "events": [
    {
      "normalised": {
        "event": {"action": "page.viewed", "outcome": "success", "provider": "notion"},
        "user": {"name": "alice@example.com", "id": "u-1", "email": "alice@example.com"},
        "source": {"ip": "198.51.100.7"}
      },
      "timestamp": {"value": "2026-12-20T11:58:00.000Z", "source": "field", "field": "timestamp"},
      "dropped": false,
      "warnings": []
    }
  ],
  "summary": {"events": 1, "bad_records": 0, "missing_time": 0, "unknown_fields": []},
  "warnings": [],
  "index": "notion-audit"
}
```

A sample can be a JSON object, or the same object as text.

## The body

| Body | Read as |
|---|---|
| One JSON object | One event |
| A JSON array of objects | One event per element |
| JSON objects, one per line (NDJSON) | One event per line |

A gzip body is accepted with the header `Content-Encoding: gzip`. Any other encoding
answers 415.

Each item is checked on its own. An item that is not a JSON object, is larger than the
event limit, is nested deeper than the limit or can never be written to storage, is
rejected and reported in `errors` with its position; the other items are accepted. An
item can never be written when its text is not valid Unicode: half of a surrogate pair
such as `"\ud83d"`, which is what is left of an emoji that was cut in the middle.
`accepted` and `rejected` say how many items were stored and how many were not. Such an
item is never a reason for a 503: the same request would fail the same way, so it is
not asked for again. `accepted` events are written to storage before the answer is
sent, so a 200 means the events are safe even if the server stops right after.

A rejected item is also kept, with its position and the start of its text, in the
connection's list of [rejected records](rejected-records.md).

## The token

Send the token in one of these ways:

| Header | Sent by |
|---|---|
| `Authorization: Bearer <token>` | curl, Fluent Bit, Vector, most webhooks |
| `Authorization: Splunk <token>` | HEC senders |
| `Authorization: Basic ...` with the token as the password | Senders that only support basic authentication |
| `X-Trailgrep-Token: <token>` | Webhooks that cannot set `Authorization` |

A token in the URL is not accepted, because URLs end up in proxy and access logs.

A token is not among the credentials that `trailgrep restore` holds after a restore
into a data directory without a store: the receiver takes events with the token of the
backup at once. A token that was replaced after that backup is accepted again, and
the one that replaced it is not; rotate it once more. See
[Backup and restore](../operations/backup-and-restore.md).

To replace a token, call `POST /v1/connections/{id}/rotate`. The old and the new token
both work until the first event arrives with the new one; then the old one stops. An
event has arrived when a request with the new token was accepted and its events were
stored. A request with the new token that stores nothing ends nothing: an empty or
refused request, one that was answered 503, or the question an Elasticsearch client
asks before it sends. Until then there is no time limit on the old token. Send
`{"revoke_old": true}` to stop the old token at once, for example after a leak.

## Splunk HEC senders

Senders that speak the HEC protocol need no change besides the URL and the token. The
receiver is found by the token, so the URL is the same for every push connection.

| Call | Meaning |
|---|---|
| `POST /services/collector/event` | HEC events: `{"event": ..., "time": ..., "host": ..., "fields": {...}}`, one or many in a body |
| `POST /services/collector` | The same |
| `POST /services/collector/raw` | Plain text, one event per line |
| `GET /services/collector/health` | Answers `{"text":"HEC is healthy","code":17}` |

Each path also answers with the suffix `/1.0`.

How an HEC event becomes a Trailgrep event:

- An `event` that is an object becomes the event's fields. An `event` that is text
  becomes `{"message": "<text>"}`, with one exception: when the connection's source type
  reads JSON and the text is one JSON object, the object becomes the event's fields. A
  collector that forwards a line without parsing it sends such text. A line of
  `/services/collector/raw` is read the same way.
- The members of `fields` are added to the event.
- `host`, `source`, `sourcetype` and `index` are kept under `hec`, for example
  `hec.host`. The HEC `index` does not choose the Trailgrep index; the connection does.
- `time` (epoch seconds) is used as the event time when the source type finds no time in
  the event itself. An event that carries its time in a field the source type reads, for
  example `@timestamp` or `eventTime` of `custom:json`, keeps that time. Collectors put
  the moment they read a line into `time`, which can be hours after the event.

This call was run in the harness and answered `{"text":"Success","code":0}`:

```bash
curl http://127.0.0.1:8280/services/collector/event \
  -H "Authorization: Splunk $PUSH_TOKEN" \
  -d '{"time": 1797767940, "host": "web-1", "sourcetype": "app", "event": {"user": "carol", "action": "delete"}, "fields": {"env": "prod"}}'
```

The event was then found with `user` `carol`, `env` `prod`, `hec.host` `web-1` and the
time `2026-12-20T11:59:00.000Z`.

HEC answers use the HEC codes, so the sender's own retry logic works:

| HTTP | Code | Text |
|---|---|---|
| 200 | 0 | Success |
| 401 | 2 | Token is required |
| 401 | 3 | Invalid authorization |
| 403 | 4 | Invalid token |
| 400 | 5 | No data |
| 400 | 6 | Invalid data format |
| 503 | 9 | Server is busy (the connection is paused, or storage refused the write). The answer has a `Retry-After` header |
| 413 | 9 | Server is busy (the body or the batch is over the limits) |
| 400 | 12 | Event field is required |
| 400 | 13 | Event field cannot be blank |

## Errors of the native endpoint

| HTTP | `error.code` | Cause | Fix |
|---|---|---|---|
| 401 | `unauthenticated` | No token in a header | Send the token in `Authorization: Bearer` or `X-Trailgrep-Token` |
| 403 | `invalid_token` | The token does not belong to this receiver, was rotated away, or its connection was deleted | Use the current token, or rotate to get a new one |
| 400 | `invalid_request` | The body is empty or holds no event, or none of its events can be written to storage | Send at least one JSON object whose text is valid Unicode |
| 413 | `payload_too_large` | The body is over 32 MiB or holds more than 50,000 events | Send smaller batches |
| 415 | `unsupported_encoding` | A `Content-Encoding` other than gzip | Send the body as it is, or gzip it |
| 503 | `paused` | The connection is paused, by a person or because the monthly budget was reached | Resume the connection, or raise the budget. Senders should retry |
| 503 | `storage_unavailable` | The server could not write the events to storage | Retry. Nothing from this request was kept |

Every 503 answer, of this endpoint and of the Splunk HEC endpoints, carries
`Retry-After: 5`: the seconds a sender should wait before it sends the same request
again. Nothing from a refused request is stored, so the sender must keep the events
until an answer of 200. The other errors carry no `Retry-After`, because sending the
same request again would fail the same way.

The other way round holds too: once the events of a request are stored, the answer is
200. Something that goes wrong after that point, such as the server failing to write
down when the connection last received events and how many, is written to the server's
log and made up with the connection's next request. It is not answered as an error,
because a sender that repeats a request whose events are stored would have them
indexed twice. The same is true of the Splunk HEC, OpenTelemetry and
Elasticsearch-compatible endpoints and of the syslog listeners.

Until that next request the note is behind by one request. The connection's count of
received events lacks its events, and a connection that had received nothing before
goes on saying that it waits for its first event (`waiting_for_first_event`, and the
reason of the `waiting` status) until the events are indexed, normally a few seconds
later.
What is still to be written down is held in the server's memory only, so a restart
before the connection's next request loses it, and the count then stays short by those
events. The events are not lost in either case: they are in storage, and they are
indexed.

An event that can never be written to storage is handled the same way at every door:
it is left out, kept in the connection's [rejected records](rejected-records.md) as
`record_not_writable`, and the other events of the request are stored. The
Elasticsearch-compatible endpoint answers 400 for that one document, the OpenTelemetry
endpoint counts it in its partial success, and a syslog listener counts the line as
`dropped.not_writable` and goes on storing the lines behind it. A Splunk HEC request
succeeds with the other events, because HEC's answer has no place for counts; when not
one event of the request can be written, it is answered 400 with code 6 and the number
of the event.

## Limits

| Limit | Value |
|---|---|
| Body size, after decompression | 33,554,432 bytes (32 MiB) |
| Events in one request | 50,000 |
| Size of one event | 1,048,576 bytes (1 MiB) |
| Nesting of one event | 128 levels of objects and arrays, unless [set otherwise](formats.md) |
| Time until an accepted event is searchable | The connection's `interval`, 10 seconds by default, plus the search engine's commit time |

- Push is at-least-once from the sender's side. A request that is sent twice is stored
  twice: Trailgrep has no way to know that two requests carry the same events. Sending the
  same two-line body twice in the harness gave four events. If your sender retries after
  a timeout, give each event an id of your own and remove repeats at query time with
  `dedup`.
- A server process that is killed in the moment after it stored a request and before
  it sent the 200 has stored the events, and the sender does not know. Its retry stores
  them a second time. Nothing else of a request that was not answered 200 is ever
  indexed, also not after a restore of an older backup: see "A request that was not
  accepted" in [Landed objects](landed-objects.md).
- There is no per-token rate limit. Protect the endpoint with your load balancer if
  senders are not under your control.
- A raw HEC line of plain text carries no time for a source type that reads JSON. It
  gets the time the request was stored unless a transform step extracts one; see
  [Timestamps](timestamps.md). A line that is a JSON object, and a line of a source type
  with a line format such as `syslog:rfc3164`, get the time they carry.
- A JSON line is opened only when it is the whole event. A line that a collector wraps
  in a field of its own, for example `{"log": "<the line>"}`, is stored as that one text
  field, without the fields of the line and without an error. Parse the line in the
  collector, as the [generated configurations](open-source-collectors.md) do.
- Indexer acknowledgment (the HEC `ack` channel) is not implemented.

See also [Custom sources](custom-sources.md) for shaping pushed events, and the
[collect API reference](../api/reference/collect.md).
