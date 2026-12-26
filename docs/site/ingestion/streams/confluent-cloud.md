---
title: Confluent Cloud
description: Read Confluent Cloud topics into Trailgrep with an API key over TLS, and check when to use an S3 sink connector instead of the built-in Kafka consumer.
order: 40
---

# Confluent Cloud

Confluent Cloud clusters speak the Kafka protocol over TLS and sign clients in with an
API key. Trailgrep reads them with its built-in [Kafka consumer](kafka.md).

> **Note** Status on 24 December 2026. The consumer is built to the documented protocol
> and tested against recorded or constructed bytes, not against the live service. No
> connection to Confluent Cloud was made.

## Shortest example

Create an API key for a service account that may read the topic. Put the key and the
secret in environment variables, then:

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
    mechanism="PLAIN",
    username=os.environ["CONFLUENT_API_KEY"],
    password=os.environ["CONFLUENT_API_SECRET"],
)
source = KafkaSource(
    "pkc-example.us-east-1.aws.confluent.cloud:9092",
    ["audit-logs"],
    SqliteStreamState("trailgrep-data/streams.sqlite"),
    name="confluent-audit",
    security=security,
)
buffer = PushBuffer(open_store("s3://example-trailgrep-data"), "collect", "confluent:audit")

runner = StreamRunner(source, buffer)
try:
    runner.run()
finally:
    runner.close()
```

The bootstrap server is shown in the cluster settings. The API key is the user name and
the API secret is the password.

## Permissions

The service account needs to describe and read each topic. It needs no access to a
consumer group, because Trailgrep does not use one. Grant nothing else.

## Check before you start

| Question | Why it matters |
|---|---|
| Which compression do the producers use? | Only uncompressed and gzip batches can be read. Many client libraries are configured with Snappy, LZ4 or Zstandard. A topic whose `compression.type` is `producer` stores whatever the producers send |
| Are values written with a Schema Registry serializer? | Avro and Protobuf values are not decoded. JSON Schema values carry a five-byte prefix before the JSON and are not decoded either |
| Do you need to see lag in the Confluent Cloud console? | The console shows lag per consumer group. Trailgrep uses none, so its position is not visible there |
| Do several teams read the topic? | Trailgrep's reader does not interfere with consumer groups. It only fetches |

If one of the first two answers rules the consumer out, use the alternative below.

## Alternative: sink the topic to S3

Confluent Cloud offers a managed Amazon S3 sink connector. It reads the topic with
Confluent's own consumer, so compression and Schema Registry formats are handled on
their side, and it writes files to your bucket.

- Choose JSON as the output format, so that each line of a file is one event.
- Choose gzip compression for the files.
- Point Trailgrep at the bucket and prefix. See [Amazon S3](../storage/amazon-s3.md).

Events then arrive when the connector closes a file, not record by record. The
connector's flush and rotation settings decide the delay.

## Limits

- Not tested against live Confluent Cloud.
- All limits of the [Kafka consumer](kafka.md#limits) apply: no consumer groups, gzip
  and uncompressed batches only, transactions not interpreted.
- Schema Registry is not contacted. Avro, Protobuf and JSON Schema framing are not
  decoded.
- OAuth sign-in to Confluent Cloud is not supported. The cluster and identity-pool
  fields that it expects alongside the token are not sent. Use an API key.
