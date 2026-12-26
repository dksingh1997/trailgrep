---
title: Forwarders
description: Which way in to use for rsyslog, syslog-ng, Fluent Bit, Vector, the OpenTelemetry Collector, Filebeat, Logstash and Splunk HEC senders, with settings to paste.
order: 61
---

# Forwarders

Most log shippers can send to Trailgrep without a plugin, because Trailgrep speaks five
protocols they already know. This page says which one to pick for which tool. The
three pages under it describe the newer three in full. To start from a source type
instead of a tool, with a complete configuration for the collector, see
[Open-source collectors](../open-source-collectors.md).

Every door ends at the same place: the receiver of a [push connection](../http-push.md).
The connection decides the source type, the index and what happens to the events
afterwards. A door only adds a way in. So the first step is always the same: create a
push connection and keep its `receiver.id` and its token.

## Which door for which tool

| Tool | Door | Page |
|---|---|---|
| rsyslog | Syslog over TCP, octet-counted | [Syslog](syslog.md) |
| syslog-ng | Syslog over TCP or TLS | [Syslog](syslog.md) |
| Network devices, appliances, anything with "remote syslog" | Syslog over UDP or TCP | [Syslog](syslog.md) |
| OpenTelemetry Collector | OTLP/HTTP (`otlphttp` exporter) | [OpenTelemetry](opentelemetry.md) |
| OpenTelemetry SDKs with an OTLP/HTTP log exporter | OTLP/HTTP | [OpenTelemetry](opentelemetry.md) |
| Filebeat, Winlogbeat, Auditbeat and the other Beats | Elasticsearch-compatible | [Elasticsearch-compatible](elastic.md) |
| Logstash | Elasticsearch-compatible | [Elasticsearch-compatible](elastic.md) |
| Fluent Bit | HTTP push (`http` output); also `es`, `opentelemetry`, `syslog`, `splunk` | [HTTP push](../http-push.md) |
| Vector | HTTP push (`http` sink); also `elasticsearch`, `socket`, `splunk_hec_logs` | [HTTP push](../http-push.md) |
| Cribl, and anything else with a Splunk HEC output | Splunk HEC-compatible | [HTTP push](../http-push.md) |
| Your own code, webhooks | HTTP push | [HTTP push](../http-push.md) |

When a tool can use more than one door, prefer them in this order: HTTP push, then
OTLP, then the Elasticsearch-compatible endpoint, then syslog. The first three keep the
structure of an event and answer every request, so the sender knows what was stored.
Syslog over UDP is the weakest: nothing tells the sender that a line was lost.

## The shortest example

Ask the server for the doors and their settings:

```bash
curl -H "Authorization: Bearer $API_KEY" \
  "http://127.0.0.1:8280/v1/intake/endpoints?receiver_id=cr_01ma9n5cg029tnnqh2k267vgx3"
```

The answer has one item per door: `http`, `splunk_hec`, `otlp`, `elastic` and `syslog`.
Each item has the URL and a list of `snippets`, one per forwarder, as text to paste:

```json
{
  "id": "otlp",
  "title": "OpenTelemetry (OTLP/HTTP logs)",
  "method": "POST",
  "url": "http://127.0.0.1:8280/v1/collect/otlp/cr_01ma9n5cg029tnnqh2k267vgx3/v1/logs",
  "content_types": ["application/x-protobuf", "application/json"],
  "snippets": [
    {"id": "otel_collector", "title": "OpenTelemetry Collector (otlphttp exporter)", "language": "yaml", "text": "..."},
    {"id": "fluent_bit", "title": "Fluent Bit (opentelemetry output)", "language": "ini", "text": "..."}
  ]
}
```

Three things in a snippet may be placeholders:

| Placeholder | Filled in when |
|---|---|
| `<host>` | The server knows its public address (`TRAILGREP_PUBLIC_URL`). It nearly always does. |
| `<receiver_id>` | You pass `?receiver_id=`. Without it the snippets are templates. |
| `<token>` | Never. Trailgrep keeps only a hash of a token, so it cannot show it. Paste the token you saved when you created the connection, or rotate it to get a new one. |

`?listener_id=` puts the port and protocol of one [syslog listener](syslog.md) into the
syslog snippets. Without it they show TCP on port 5514. The call needs the
`connections:read` permission.

## Splunk HEC senders

The Splunk HEC-compatible receiver is described on the [HTTP push](../http-push.md)
page. The settings for three common senders:

```bash
curl -sS 'https://<host>/services/collector/event' \
  -H 'Authorization: Splunk <token>' \
  -d '{"event": {"message": "hello from an HEC sender"}}'
```

```ini
[OUTPUT]
    Name            splunk
    Match           *
    Host            <host>
    Port            443
    Splunk_Token    <token>
    Splunk_Send_Raw Off
    Tls             On
```

```toml
[sinks.trailgrep_hec]
type = "splunk_hec_logs"
inputs = ["<your source or transform>"]
endpoint = "https://<host>"
default_token = "<token>"
encoding.codec = "json"
```

A Splunk Universal Forwarder is a different matter. Its own HTTP output was not tried
here, and as far as we know it speaks Splunk's forwarder protocol over HTTP, which is
not HEC. Until that is tested, send from a forwarder through a tool in the table above.

## What was tested

None of the settings on these pages was run against the real forwarder. The option
names were read from each tool's source code or documentation in December 2026, and the
endpoints were tested with requests built by hand to look like the ones those tools
send. The option names of syslog-ng were written from memory and not checked against
its source. If a snippet does not work with your version of a tool, the pages below say
what the endpoint expects, which is what to compare against.
