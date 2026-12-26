---
title: Syslog and CEF sink
description: Forward alerts to a syslog receiver over UDP, TCP or TLS, in Common Event Format or as JSON.
order: 140
---

# Syslog and CEF sink

The syslog sink sends each alert as one RFC 5424 syslog message. The message body is
either ArcSight Common Event Format (CEF) or the detection as JSON. Use it to forward
alerts to a SIEM or a log collector that takes syslog input.

> **Note** Status: tested here only against the RFC 5424, RFC 6587 and CEF formats with a fake socket, not against a live receiver.

## Configure the sink

```yaml
name: siem-syslog
type: syslog
config:
  host: syslog.example.com
  port: 6514
  protocol: tls
```

See [Sinks](../sinks.md) for how to create a sink and for the options every sink shares.

## Fields

| Field | Type | Required | Secret | Description |
|---|---|---|---|---|
| `host` | host | yes | no | Syslog receiver host name or address. |
| `port` | integer | no | no | Receiver port (6514 is usual for tls). Default: `514`. |
| `protocol` | enum | no | no | udp sends one datagram per alert; tcp and tls keep delivery reliable. Default: `udp`. One of: `udp`, `tcp`, `tls`. |
| `format` | enum | no | no | Message body: ArcSight Common Event Format, or the detection as JSON. Default: `cef`. One of: `cef`, `json`. |
| `facility` | integer | no | no | Syslog facility number, 0 to 23. 4 is security/authorization. Default: `4`. |
| `app_name` | string | no | no | APP-NAME field. Default: `trailgrep`. |
| `hostname` | string | no | no | HOSTNAME field. Default: `trailgrep`. |
| `framing` | enum | no | no | How messages are separated on tcp and tls (RFC 6587). Default: `octet`. One of: `octet`, `newline`. |

## Transport

| `protocol` | Behavior |
|---|---|
| `udp` | One datagram per alert. Nothing confirms that it arrived, and a long alert can be cut by the network. This is the default because it is what most receivers listen for. |
| `tcp` | Connects, sends the message and closes. A refused connection or a timeout is retried. The message is not encrypted. |
| `tls` | As `tcp`, encrypted. The receiver's certificate is checked against `host`. A certificate that does not verify fails the delivery and is not retried. |

On `tcp` and `tls`, `framing` says how the receiver finds the end of a message:

- `octet` puts the length of the message in front of it, as in the example below. Use it
  when the receiver supports octet counting.
- `newline` ends the message with a line feed.

Prefer `tls` whenever the receiver supports it. Alerts can contain user names, addresses
and other details of your environment.

## What is sent

This is the message for the sample alert on the
[alert formatting](../alert-formatting.md) page. The number in front is the octet count.

```text
TLS syslog+tls://syslog.example.com:6514

829 <35>1 2026-12-20T10:05:00.000Z trailgrep trailgrep - alert - CEF:0|Trailgrep|Trailgrep|1|aws.iam.access-key-created-for-another-user|Access key created for deploy-bot by arn:aws:iam::111122223333:user/alice|8|externalId=d_01JFM3Z8Q4X7T2V9B6KDNRHW5C act=trigger cnt=1 cat=attack.persistence,attack.t1098.001 msg=A principal created an access key for a different IAM user, a common persistence step.\n\n1 matching event in 5m for userIdentity.arn \= arn:aws:iam::111122223333:user/alice. rt=1797761100000 cs1Label=ruleName cs1=IAM access key created for another user cs2Label=group cs2=userIdentity.arn\=arn:aws:iam::111122223333:user/alice cs3Label=alertUrl cs3=https://trailgrep.example.com/alerts/d_01JFM3Z8Q4X7T2V9B6KDNRHW5C cs4Label=runbook cs4=https://example.com/runbooks/iam-keys cs5Label=fields cs5=Source IP: 198.51.100.7
```

The syslog header fields are:

| Part | Value |
|---|---|
| Priority | `facility` times 8 plus the syslog severity. Facility 4 and a high alert give `<35>`. |
| Timestamp | The detection time in UTC. |
| Host name | `hostname`, `trailgrep` by default. |
| App name | `app_name`, `trailgrep` by default. |
| Message ID | `alert`, or `resolve` when the alert is closed. |

Severity mapping:

| Trailgrep severity | Syslog severity | CEF severity |
|---|---|---|
| `critical` | 2 (critical) | 10 |
| `high` | 3 (error) | 8 |
| `medium` | 4 (warning) | 5 |
| `low` | 5 (notice) | 3 |
| `info` | 6 (informational) | 1 |

## CEF fields

The CEF header is `CEF:0|Trailgrep|Trailgrep|1|<rule id>|<alert title>|<severity>|`.

| Extension key | Value |
|---|---|
| `externalId` | The detection ID. |
| `act` | `trigger` or `resolve`. |
| `cnt` | The number of matching events. |
| `cat` | The rule's tags, separated by commas. |
| `msg` | The alert body as plain text, cut at 1,000 characters. |
| `rt` | The detection time in epoch milliseconds. |
| `cs1`, `cs1Label` | The rule name, labeled `ruleName`. |
| `cs2`, `cs2Label` | The group value, labeled `group`. |
| `cs3`, `cs3Label` | The alert link, labeled `alertUrl`. |
| `cs4`, `cs4Label` | The runbook link, labeled `runbook`. |
| `cs5`, `cs5Label` | The alert fields, labeled `fields`. |

An extension with no value is left out.

The sink escapes event data as CEF requires: `|` and `\` in the header, and `=`, `\` and
line breaks in extension values. A field value that contains ` act=allow` therefore stays
inside its own extension and cannot add or change another key. Line breaks never reach
the wire, so one alert is always one message.

## JSON instead of CEF

```yaml
name: siem-syslog-json
type: syslog
config:
  host: syslog.example.com
  port: 6514
  protocol: tls
  format: json
```

The message body is then the detection record with a `trailgrep` object added, on one line.
The [webhook sink](webhook.md) page describes that object. A record longer than 60,000
characters is sent without its sample events and with `"truncated": true`.

## Responses and retries

- Syslog has no reply. On `tcp` and `tls` a delivery counts as sent when the bytes were
  written to the connection. On `udp` it counts as sent when the datagram left Trailgrep.
- A refused connection, a timeout or a reset is retried with backoff.

## Limits

- The host must not resolve to a loopback, link-local or private address unless the sink
  has `allow_private: true`. A syslog receiver is often inside your network, so you will
  usually need that setting. See [the security notes](../sinks.md#security).
- The sink opens a new connection for each alert. It does not keep a connection open.
- Client certificates for mutual TLS are not supported.
- CEF custom string keys are fixed. A rule cannot add its own extension keys.
