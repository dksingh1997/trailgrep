---
title: OpenTelemetry
description: Send logs over OTLP/HTTP from the OpenTelemetry Collector, an SDK, Fluent Bit or Vector. One event per log record, protobuf or JSON.
order: 63
---

# OpenTelemetry

Trailgrep takes logs over OTLP/HTTP, the HTTP form of the OpenTelemetry protocol. Each log
record becomes one event. The body may be binary protobuf or JSON, and either may be
gzip.

```text
POST /v1/collect/otlp/{receiver_id}/v1/logs
```

`{receiver_id}` is the `receiver.id` of a [push connection](../http-push.md), and the
token is that connection's token. Create the connection with the source type
`custom:json`: the events arrive structured and need no parsing.

Only logs and only HTTP. There is no OTLP/gRPC endpoint and no endpoint for traces or
metrics; point those exporters elsewhere.

## The shortest example

```bash
curl -sS -X POST 'https://<host>/v1/collect/otlp/<receiver_id>/v1/logs' \
  -H 'Authorization: Bearer <token>' \
  -H 'Content-Type: application/json' \
  -d '{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"checkout"}}]},"scopeLogs":[{"logRecords":[{"timeUnixNano":"1798106400000000000","severityText":"INFO","body":{"stringValue":"hello from curl"}}]}]}]}'
```

```json
{}
```

An empty object means every record was stored. The event:

```json
{
  "time": "2026-12-24T10:00:00Z",
  "severity_text": "INFO",
  "body": "hello from curl",
  "resource": {"service.name": "checkout"}
}
```

The request was sent to the server code in a test harness, not over a network.

## Settings to paste

OpenTelemetry Collector:

```yaml
receivers:
  otlp:
    protocols:
      grpc:
      http:

exporters:
  otlphttp/trailgrep:
    logs_endpoint: "https://<host>/v1/collect/otlp/<receiver_id>/v1/logs"
    encoding: proto
    compression: gzip
    headers:
      Authorization: "Bearer <token>"

service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [otlphttp/trailgrep]
```

The exporter is called `otlphttp` in every Collector release so far. Collectors from
2026 on also call it `otlp_http` and keep the older name; both take these settings.
`logs_endpoint` is the whole URL. If you would rather set `endpoint`, which has
`/v1/logs` added to it, use `https://<host>/v1/collect/otlp`: without a receiver id in
the URL the token alone finds the receiver.

Fluent Bit:

```ini
[OUTPUT]
    Name                 opentelemetry
    Match                *
    Host                 <host>
    Port                 443
    Logs_uri             /v1/collect/otlp/<receiver_id>/v1/logs
    Header               Authorization Bearer <token>
    Compress             gzip
    Log_response_payload True
    Tls                  On
```

Vector:

```toml
[sinks.trailgrep_otlp]
type = "opentelemetry"
inputs = ["<your opentelemetry source>.logs"]

[sinks.trailgrep_otlp.protocol]
type = "http"
uri = "https://<host>/v1/collect/otlp/<receiver_id>/v1/logs"
method = "post"
encoding.codec = "json"
framing.method = "newline_delimited"
batch.max_events = 1
auth.strategy = "bearer"
auth.token = "<token>"

[sinks.trailgrep_otlp.protocol.request.headers]
content-type = "application/json"
```

Vector's `opentelemetry` sink passes OTLP on. It is for events that reached Vector
through its `opentelemetry` source, and it does not build OTLP from other events. For
anything else use Vector's `http` sink with [HTTP push](../http-push.md).

## The token

Send it the way the HTTP push takes it:

| Header | Example |
|---|---|
| `Authorization: Bearer` | `Authorization: Bearer <token>` |
| `X-Trailgrep-Token` | `X-Trailgrep-Token: <token>` |
| `Authorization: Splunk` | `Authorization: Splunk <token>` |
| Basic authentication | Any user name, the token as the password |

A token in the URL is not accepted.

## The event

| Field | From | Notes |
|---|---|---|
| `time` | `time_unix_nano`, else `observed_time_unix_nano` | RFC 3339 in UTC, with as many decimals as the value needs, up to nine (`2026-12-24T10:00:00Z`, `2026-12-24T10:00:00.123456789Z`). Left out when both are 0; the event then gets its arrival time |
| `observed_time` | `observed_time_unix_nano` | When set |
| `severity_text` | `severity_text` | As sent |
| `severity_number` | `severity_number` | 1 to 24, as sent |
| `body` | `body` | See below |
| `attributes` | the record's `attributes` | An object; search a key as `attributes.http.method` |
| `resource` | the resource's `attributes` | An object; `resource.service.name` |
| `scope_name`, `scope_version` | the instrumentation scope | When set |
| `scope_attributes` | the scope's `attributes` | When set |
| `trace_id`, `span_id` | `trace_id`, `span_id` | Lower-case hex. Left out when empty or all zeros |
| `flags` | `flags` | When not 0 |
| `event_name` | `event_name` | When set |
| `dropped_attributes_count` | `dropped_attributes_count` | When not 0 |

The body keeps the type the sender gave it:

| Body sent as | In the event |
|---|---|
| A string | The same string. It is never parsed, even when it looks like JSON |
| A key-value list | An object |
| An array | A list |
| A number or a boolean | The same |
| Bytes | Base64 text |
| Nothing | No `body` field |

Attribute values follow the same rules. A double that JSON cannot hold becomes the
text `NaN`, `Infinity` or `-Infinity`. When a key is sent twice the last value wins,
and an attribute with an empty key is left out.

## JSON

The JSON form is the standard OTLP mapping: `resourceLogs`, `scopeLogs`, `logRecords`,
values as `{"stringValue": ...}`, `{"intValue": ...}` and so on, 64-bit numbers as
numbers or as decimal text, trace and span ids as hex. The original field names
(`resource_logs`, `time_unix_nano`) are read as well.

## Answers

The answer is in the encoding of the request: JSON for JSON, protobuf for protobuf.

| Status | Body | When |
|---|---|---|
| 200 | `{}`, or an empty protobuf message | Every record was stored |
| 200 | `partialSuccess` with `rejectedLogRecords` and `errorMessage` | Some records were stored and some were not. The message says how many and why. Do not send the request again |
| 400 | A status message | The body is not an OTLP logs request, or the gzip is damaged |
| 401 | A status message | No token, or not the token of this receiver |
| 413 | A status message, or the API's error body | More than 50,000 records, or a body over the server's size limit (32 MB after decompression unless `TRAILGREP_MAX_BODY_BYTES` says otherwise). The server refuses an oversize body before this endpoint sees it, so that answer has the API's error body |
| 415 | A status message | The `Content-Type` is neither `application/x-protobuf` nor `application/json` |
| 429 | The API's error body | Too many requests; `Retry-After` says how long to wait |
| 503 | A status message | The connection is paused, or storage could not take the events; `Retry-After` is set |

A status message is `{"code": ..., "message": "..."}` in JSON and a `google.rpc.Status`
in protobuf, which is what OTLP exporters expect. The message is a sentence that says
what to change.

One record is rejected on its own, and the rest of the request stored, when it is
larger than 1 MB as an event, when a value nests more than 32 levels deep, when it has
nothing in it, or, in JSON, when a field has the wrong type. A JSON request that nests
more than 512 levels deep as a whole is refused with 400.

The Collector retries 429 and 503 and drops a batch on the other errors, so a 400 or a
401 shows up in its own log as a permanent error with the message from this table.

## What was tested

Both encodings are tested with requests built by hand: the protobuf ones byte by byte
from the published field numbers, so the reader is not checked against its own writer
alone. Truncated and damaged requests are refused without an error on the server. None
of this was run against the OpenTelemetry Collector, an SDK, Fluent Bit or Vector; the
settings above were written from their documentation and source.
