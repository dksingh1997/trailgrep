---
title: Redpanda
description: Read Redpanda topics into Trailgrep with the built-in Kafka consumer over TLS and SCRAM, or deliver them through Redpanda Connect, and check the limits.
order: 50
---

# Redpanda

Redpanda implements the Kafka protocol. Trailgrep reads Redpanda topics with its built-in
[Kafka consumer](kafka.md), for self-hosted clusters and for Redpanda Cloud.

> **Note** Status on 24 December 2026. The consumer is built to the documented Kafka
> protocol and tested against recorded or constructed bytes, not against the live
> service. No connection to a Redpanda broker was made, self-hosted or cloud.

## Shortest example

A cluster with TLS and SCRAM sign-in, which is what Redpanda Cloud uses:

```python
import os

from trailgrep.ingest.push import PushBuffer
from trailgrep.objstore import open_store
from trailgrep.streams.kafka import KafkaSource
from trailgrep.streams.kafka_sasl import KafkaSecurity
from trailgrep.streams.runner import StreamRunner
from trailgrep.streams.state import SqliteStreamState

security = KafkaSecurity(
    tls=True,
    mechanism="SCRAM-SHA-256",
    username="trailgrep-reader",
    password=os.environ["REDPANDA_PASSWORD"],
)
source = KafkaSource(
    "redpanda-0.example.com:9092,redpanda-1.example.com:9092",
    ["audit-logs"],
    SqliteStreamState("trailgrep-data/streams.sqlite"),
    name="redpanda-audit",
    security=security,
)
buffer = PushBuffer(open_store("s3://example-trailgrep-data"), "collect", "redpanda:audit")

runner = StreamRunner(source, buffer)
try:
    runner.run()
finally:
    runner.close()
```

For a development cluster without TLS and without sign-in, leave `security` out.

## Settings to match

| Redpanda setting | Trailgrep side |
|---|---|
| SASL mechanism of the user, `SCRAM-SHA-256` or `SCRAM-SHA-512` | The same value as `mechanism` |
| TLS on the Kafka listener | `tls=True`. Add `cafile` when the certificate comes from a private authority |
| Client certificates required | `certfile` and `keyfile` |
| The advertised Kafka addresses of the brokers | They must be reachable from Trailgrep. The consumer connects to the address each broker advertises, not only to the bootstrap address |

Give the user an ACL that allows describing and reading the topics. No ACL on a
consumer group is needed, because Trailgrep does not use one.

## Compatibility

When it connects, Trailgrep asks the broker which request versions it offers. If a version
that Trailgrep needs is missing, it stops with an error that names the request. No
Redpanda release was tried, so treat the first connection as a test.

As with Kafka, only uncompressed and gzip record batches can be read. A topic whose
`compression.type` is `producer` stores whatever the producers send. Check what your
producers use before you start.

## Alternative: Redpanda Connect

Redpanda Connect can read the topic with its own consumer and deliver the events
somewhere Trailgrep reads:

- **To an S3 bucket.** Write batches as gzip-compressed, newline-delimited JSON files.
  Trailgrep then reads the bucket. See [Amazon S3](../storage/amazon-s3.md).
- **To Trailgrep's HTTP receiver.** Post batches as newline-delimited JSON. See the receiver
  description on the [Cribl](cribl.md#send-to-the-http-push-endpoint) page; the request
  format is the same.

Use this route when topics are compressed with Snappy, LZ4 or Zstandard, or when you
need a consumer group.

## Limits

- Not tested against live Redpanda.
- All limits of the [Kafka consumer](kafka.md#limits) apply: no consumer groups, gzip
  and uncompressed batches only, transactions not interpreted.
- Trailgrep's read position does not appear in Redpanda Console's consumer group view.
- Schema Registry formats are not decoded.
