---
title: Amazon MSK
description: Read topics from Amazon MSK with IAM access control or SCRAM, grant the right kafka-cluster permissions, and check the limits of the built-in Kafka consumer.
order: 30
---

# Amazon MSK

Amazon MSK runs Apache Kafka for you. Trailgrep reads MSK topics with its built-in
[Kafka consumer](kafka.md) and can sign in with IAM, so that no Kafka password has to be
stored.

> **Note** Status on 24 December 2026. The consumer and the IAM sign-in are built to the
> documented protocol and tested against recorded or constructed bytes, not against the
> live service. The IAM token is checked in tests by a simulated broker that verifies
> its signature. No connection to an MSK cluster was made.

## Shortest example

```python
from trailgrep.ingest.push import PushBuffer
from trailgrep.objstore import open_store
from trailgrep.streams.kafka import KafkaSource
from trailgrep.streams.kafka_sasl import KafkaSecurity
from trailgrep.streams.runner import StreamRunner
from trailgrep.streams.state import SqliteStreamState

security = KafkaSecurity(tls=True, mechanism="AWS_MSK_IAM", region="us-east-1")
source = KafkaSource(
    "b-1.example.abc123.c2.kafka.us-east-1.amazonaws.com:9098",
    ["audit-logs"],
    SqliteStreamState("trailgrep-data/streams.sqlite"),
    name="msk-audit",
    security=security,
)
buffer = PushBuffer(open_store("s3://example-trailgrep-data"), "collect", "msk:audit")

runner = StreamRunner(source, buffer)
try:
    runner.run()
finally:
    runner.close()
```

Use the bootstrap brokers that the MSK console lists for IAM authentication. Trailgrep must
be able to reach them over the network, which usually means running inside the
cluster's VPC.

## Ways to sign in

| Cluster authentication | `KafkaSecurity` arguments | Usual port inside the VPC |
|---|---|---|
| IAM access control | `tls=True, mechanism="AWS_MSK_IAM", region=...` | 9098 |
| SASL/SCRAM | `tls=True, mechanism="SCRAM-SHA-512", username=..., password=...` | 9096 |
| Mutual TLS | `tls=True, certfile=..., keyfile=...` | 9094 |
| TLS without sign-in | `tls=True` | 9094 |

MSK Serverless offers IAM only. The ports are the ones AWS documents; check the
bootstrap string that your cluster shows.

## How IAM sign-in works

1. Trailgrep finds AWS credentials the same way as for S3. See
   [how Trailgrep signs in](../storage/amazon-s3.md#how-trailgrep-signs-in).
2. It signs a `kafka-cluster:Connect` request for the cluster's region with Signature
   Version 4. The signed request is valid for 15 minutes.
3. It sends the signed request to the broker as a bearer token, through the
   SASL OAUTHBEARER mechanism. This is the method AWS provides for clients that are
   not written in Java.
4. The broker reports how long the session is valid. After four fifths of that time,
   Trailgrep opens a new connection and signs in with a new token.

The secret key is never sent, and the token is not written to logs.

To sign in as a different role, build the credentials yourself and pass them in:

```python
from trailgrep.aws.credentials import default_credentials
from trailgrep.streams.kafka_sasl import KafkaSecurity

credentials = default_credentials(
    role_arn="arn:aws:iam::111122223333:role/trailgrep-read-msk",
    external_id="example-external-id",
    region="us-east-1",
)
security = KafkaSecurity(
    tls=True, mechanism="AWS_MSK_IAM", region="us-east-1", credentials=credentials
)
```

## IAM policy

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ConnectToCluster",
      "Effect": "Allow",
      "Action": "kafka-cluster:Connect",
      "Resource": "arn:aws:kafka:us-east-1:111122223333:cluster/example-cluster/*"
    },
    {
      "Sid": "ReadAuditTopic",
      "Effect": "Allow",
      "Action": [
        "kafka-cluster:DescribeTopic",
        "kafka-cluster:ReadData"
      ],
      "Resource": "arn:aws:kafka:us-east-1:111122223333:topic/example-cluster/*/audit-logs"
    }
  ]
}
```

No permission on a consumer group is needed, because Trailgrep does not use one.

> **Note** This policy was written from the AWS documentation of MSK IAM access
> control and was not applied to a cluster. If a read is refused, the broker's error
> names the missing action.

## If the built-in consumer does not fit

The consumer cannot read Snappy, LZ4 or Zstandard batches and has no consumer groups.
When that rules it out, deliver the topic to an S3 bucket instead, for example with an
S3 sink connector on MSK Connect or with Amazon Data Firehose, and let Trailgrep read the
bucket. Write newline-delimited JSON, gzip-compressed. See
[Amazon S3](../storage/amazon-s3.md).

## Limits

- Not tested against a live MSK cluster, provisioned or serverless.
- IAM sign-in uses OAUTHBEARER with a signed token. The `AWS_MSK_IAM` wire mechanism
  that the Java client library uses is not built. According to the AWS documentation,
  clusters with IAM access control accept both.
- All limits of the [Kafka consumer](kafka.md#limits) apply: no consumer groups, gzip
  and uncompressed batches only, transactions not interpreted.
- Trailgrep's read position does not appear in MSK's consumer lag metrics, because those
  are computed per consumer group.
