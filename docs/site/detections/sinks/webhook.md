---
title: Webhook sink
description: Send alerts as JSON to any HTTPS endpoint, with custom headers, a templated body and a signature your receiver can verify.
order: 30
---

# Webhook sink

The webhook sink sends each alert as a JSON request to an endpoint you run or to a tool
that accepts webhooks. Use it for a destination that has no sink of its own, or when you
want the full detection record in your own automation. You can sign every request so the
receiver can prove it came from Trailgrep and was not replayed.

> **Note** Status: tested here only against the request format described on this page, with a fake transport, not against a live endpoint.

## Configure the sink

```yaml
name: soar-intake
type: webhook
config:
  url: https://hooks.example.com/trailgrep
  hmac_secret: example-signing-secret
```

See [Sinks](../sinks.md) for how to create a sink and for the options every sink shares.

## Fields

| Field | Type | Required | Secret | Description |
|---|---|---|---|---|
| `url` | url | yes | no | Endpoint that accepts a JSON request body. |
| `method` | enum | no | no | HTTP method. Default: `POST`. One of: `POST`, `PUT`. |
| `headers` | map | no | no | Extra request headers, for example an Authorization header. Values are stored as secrets. |
| `hmac_secret` | secret | no | yes | When set, each request carries a timestamp header and an HMAC-SHA256 signature header. |
| `signature_header` | string | no | no | Name of the signature header. Default: `X-Trailgrep-Signature`. |
| `body_template` | text | no | no | A JSON template for the request body. Default: the detection record. |

`headers` is a map of header name to value. A value may not contain a line break. The
headers `Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Upgrade`, `TE`,
`Trailer` and `Expect` cannot be set. Every header value is treated as a secret: it is
never returned by the API and never written to a delivery record.

## What is sent

This is the request for the sample alert on the
[alert formatting](../alert-formatting.md) page, with the sink above.

```text
POST https://hooks.example.com/trailgrep
Content-Type: application/json
User-Agent: trailgrep-sinks/1
X-Trailgrep-Event: alert.triggered
Idempotency-Key: feb0db5ce1ae290bce58fbb5c46600e6
X-Trailgrep-Timestamp: 1797761100
X-Trailgrep-Signature: [redacted]

{
  "_time": "2026-12-20T10:05:00.000Z",
  "_type": "trailgrep:detection",
  "count": 1,
  "detection_id": "d_01JFM3Z8Q4X7T2V9B6KDNRHW5C",
  "fields": [{"label": "Source IP", "value": "198.51.100.7"}],
  "group": {"userIdentity.arn": "arn:aws:iam::111122223333:user/alice"},
  "latency_ms": 840,
  "mode": "stream",
  "rule_id": "aws.iam.access-key-created-for-another-user",
  "rule_name": "IAM access key created for another user",
  "samples": [
    {
      "_time": "2026-12-20T10:01:00.000Z",
      "_type": "aws:cloudtrail",
      "eventName": "CreateAccessKey",
      "requestParameters": {"userName": "deploy-bot"},
      "sourceIPAddress": "198.51.100.7",
      "userIdentity": {"arn": "arn:aws:iam::111122223333:user/alice", "userName": "alice"}
    }
  ],
  "severity": "high",
  "status": "active",
  "tags": ["attack.persistence", "attack.t1098.001"],
  "title": "Access key created for deploy-bot by arn:aws:iam::111122223333:user/alice",
  "trailgrep": {
    "alert_url": "https://trailgrep.example.com/alerts/d_01JFM3Z8Q4X7T2V9B6KDNRHW5C",
    "event": "alert.triggered",
    "runbook": "https://example.com/runbooks/iam-keys",
    "text": "A principal created an access key for a different IAM user, a common persistence step.\n\n1 matching event in 5m for userIdentity.arn = arn:aws:iam::111122223333:user/alice.",
    "title": "Access key created for deploy-bot by arn:aws:iam::111122223333:user/alice",
    "version": 1
  },
  "window_end": "2026-12-20T10:05:00.000Z",
  "window_start": "2026-12-20T10:00:00.000Z"
}
```

The body is the detection record with one added object, `trailgrep`:

| Key | Meaning |
|---|---|
| `trailgrep.event` | `alert.triggered`, `alert.resolved`, `alert.test`, `alert.digest` or `alert.rate_limit_summary`. |
| `trailgrep.version` | Version of this body format. Currently `1`. |
| `trailgrep.title` | The rendered alert title. |
| `trailgrep.text` | The rendered alert body as plain text. |
| `trailgrep.alert_url` | Link to the alert in Trailgrep. Present when Trailgrep knows its own URL. |
| `trailgrep.runbook` | The rule's runbook link, when it has one. |

The request headers are:

| Header | Meaning |
|---|---|
| `X-Trailgrep-Event` | The same value as `trailgrep.event`. |
| `Idempotency-Key` | The same for every attempt to deliver one alert to one sink. Use it to drop repeats. |
| `X-Trailgrep-Timestamp` | Send time in epoch seconds. Sent when `hmac_secret` is set. |
| `X-Trailgrep-Signature` | `v1=` and the signature. Sent when `hmac_secret` is set. Shown as `[redacted]` above because delivery records hide it. |

## Verify the signature

The signature is an HMAC-SHA256, in hexadecimal, of the timestamp, a dot and the exact
bytes of the request body. The key is `hmac_secret`. Because the timestamp is part of the
signed text, a recorded request cannot be sent again later with a new timestamp.

A receiver does three things: reject a timestamp that is too old, compute the signature
over the raw body, and compare in constant time.

```python
import hashlib
import hmac


def verify(secret, body, timestamp, signature, now, tolerance=300):
    """Return True when the request is recent and its signature matches."""
    try:
        sent = int(timestamp)
    except (TypeError, ValueError):
        return False
    if abs(now - sent) > tolerance:
        return False
    message = str(sent).encode("ascii") + b"." + body
    expected = "v1=" + hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected.encode("ascii"), signature.encode("ascii", "replace"))


assert verify(
    "example-signing-secret",
    b'{"hello":"world"}',
    "1797761100",
    "v1=3e6033019bf904d560756d8927e633b2075c3af93e1144aa58fdcfdd480d2c40",
    now=1797761130,
)
```

Use the values in the `assert` to test your own receiver: the secret
`example-signing-secret`, the body `{"hello":"world"}` and the timestamp `1797761100`
give the signature shown.

- Verify the bytes you received. Do not parse the JSON and print it again first.
- A retry is signed again, so each attempt has its own timestamp.
- Set `signature_header` if your receiver expects another header name.

## Change the body

Set `body_template` to send your own JSON. It is a template in the
[alert formatting](../alert-formatting.md) language, rendered in JSON mode.

```yaml
name: ticket-intake
type: webhook
config:
  url: https://hooks.example.com/trailgrep
  headers:
    Authorization: Bearer example-token
  body_template: |
    {
      "summary": "{{ title }}",
      "severity": "{{ severity }}",
      "user": "{{ requestParameters.userName }}",
      "count": {{ count }},
      "tags": {{ tags }},
      "first_event": {{ samples | first }},
      "link": "{{ link }}"
    }
```

```text
POST https://hooks.example.com/trailgrep
Content-Type: application/json
User-Agent: trailgrep-sinks/1
X-Trailgrep-Event: alert.triggered
Authorization: [redacted]
Idempotency-Key: 69aec45e0a93b76a0a869da48bf33eed

{
  "summary": "Access key created for deploy-bot by arn:aws:iam::111122223333:user/alice",
  "severity": "high",
  "user": "deploy-bot",
  "count": 1,
  "tags": ["attack.persistence", "attack.t1098.001"],
  "first_event": {
    "_time": "2026-12-20T10:01:00.000Z",
    "_type": "aws:cloudtrail",
    "eventName": "CreateAccessKey",
    "requestParameters": {"userName": "deploy-bot"},
    "sourceIPAddress": "198.51.100.7",
    "userIdentity": {"arn": "arn:aws:iam::111122223333:user/alice", "userName": "alice"}
  },
  "link": "https://trailgrep.example.com/alerts/d_01JFM3Z8Q4X7T2V9B6KDNRHW5C"
}
```

In JSON mode a placeholder inside a string is escaped as string content. A placeholder
outside a string is written as a complete JSON value, so `{{ tags }}` becomes a list and
`{{ count }}` a number. Event data cannot add a key or end a string early. A template
whose result is not valid JSON fails; the sink then sends the default body, so the alert
is not lost, and the delivery record names the template error.

A rule can also set a body for this sink only, with `payload` under `alert.sinks`:

```yaml
alert:
  sinks:
    webhook:
      payload: |
        {"rule": "{{ rule.id }}", "who": "{{ userIdentity.arn }}", "events": {{ count }}}
```

## Responses and retries

- Any `2xx` response counts as delivered.
- `408`, `425`, `429` and `5xx` responses, timeouts and connection errors are retried with
  backoff. Other `4xx` responses fail at once.
- A redirect is a failure. The sink never follows it, because a redirect could point the
  request at an internal address.
- When the alert is closed in Trailgrep, the sink sends the record again with
  `trailgrep.event` set to `alert.resolved`.

## Limits

- The URL must be `https` and must not point at a loopback, link-local or private
  address. See [the security notes](../sinks.md#security) for `allow_private` and
  `allow_http`.
- The methods are `POST` and `PUT`.
- The sink reads at most 64 KB of a response and keeps the first 500 characters in the
  delivery record.
