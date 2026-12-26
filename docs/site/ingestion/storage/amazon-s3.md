---
title: Amazon S3
description: Read log files from Amazon S3 with a read-only IAM policy, have the bucket announce new objects through SQS, and check the limits of the S3 connection.
order: 10
---

# Amazon S3

Use this connection to read log files that AWS services and other tools write to an S3
bucket, and to store the objects Trailgrep writes itself. Trailgrep talks to S3 with its own
client, built on the Python standard library. No AWS SDK is needed.

> **Note** Status on 24 December 2026. The S3 and SQS clients are built to the
> documented protocol and tested against recorded or constructed bytes, not against the
> live service. Request signing is checked against the examples AWS publishes. The IAM
> policies on this page were not applied and the AWS CLI command was not run, because
> that needs an AWS account.

## Shortest example

```python
from trailgrep.objstore import open_store

store = open_store("s3://example-logs/AWSLogs?region=us-east-1")
for item in store.list("111122223333/CloudTrail/"):
    print(item.key, item.size, item.last_modified)

with store.open("111122223333/CloudTrail/us-east-1/2026/12/24/example.json.gz") as body:
    first_bytes = body.read(1024)
```

The store finds credentials by itself, in the order described below.

## How Trailgrep signs in

The first of these that yields keys is used:

1. `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`, with `AWS_SESSION_TOKEN` if set.
2. A web identity token: `AWS_WEB_IDENTITY_TOKEN_FILE` and `AWS_ROLE_ARN`. This is what
   IAM roles for service accounts on EKS provide.
3. The shared AWS files, `~/.aws/credentials` and `~/.aws/config`. The profile is the
   `profile` option, then `AWS_PROFILE`, then `default`. Static keys, `role_arn` with
   `source_profile`, and `role_arn` with `web_identity_token_file` are understood. A
   file that is missing or cannot be read is skipped quietly.
4. Container credentials, which ECS tasks and EKS Pod Identity provide.
5. The EC2 instance metadata service, version 2.

Temporary credentials are renewed five minutes before they expire. If S3 answers that a
token expired, the credentials are fetched again and the request is repeated.

### Read a bucket in another account

Give the store a role to assume. Trailgrep signs in as above, then calls
`sts:AssumeRole` with the external ID.

```python
from trailgrep.objstore import open_store

store = open_store(
    "s3://example-logs/AWSLogs"
    "?region=us-east-1"
    "&role_arn=arn:aws:iam::111122223333:role/trailgrep-read-logs"
    "&external_id=example-external-id"
)
```

The role in the other account needs a trust policy that names the identity Trailgrep runs
as and requires the external ID:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {"AWS": "arn:aws:iam::111122223333:role/trailgrep-service"},
      "Action": "sts:AssumeRole",
      "Condition": {"StringEquals": {"sts:ExternalId": "example-external-id"}}
    }
  ]
}
```

## IAM policy

This policy lets Trailgrep list and read one log bucket and consume one queue. It grants no
write access to the log bucket.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ListLogBucket",
      "Effect": "Allow",
      "Action": "s3:ListBucket",
      "Resource": "arn:aws:s3:::example-logs"
    },
    {
      "Sid": "ReadLogObjects",
      "Effect": "Allow",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::example-logs/*"
    },
    {
      "Sid": "ConsumeNewObjectQueue",
      "Effect": "Allow",
      "Action": [
        "sqs:ReceiveMessage",
        "sqs:DeleteMessage",
        "sqs:ChangeMessageVisibility"
      ],
      "Resource": "arn:aws:sqs:us-east-1:111122223333:trailgrep-new-objects"
    }
  ]
}
```

- Add `kms:Decrypt` on the key if the bucket encrypts objects with your own KMS key.
- A bucket that Trailgrep writes to, such as the one that holds collected events, also
  needs `s3:PutObject` and `s3:DeleteObject` on its objects.
- Without `s3:ListBucket`, S3 answers "access denied" instead of "not found" for a
  missing object, and Trailgrep reports that as an error.

[AWS setup](../../getting-started/aws-setup.md) creates a role with these permissions.

## Options

| URL option | Environment variable | Default | Meaning |
|---|---|---|---|
| `region` | `TRAILGREP_S3_REGION`, then `AWS_REGION`, `AWS_DEFAULT_REGION`, the profile | `us-east-1` | Region of the bucket |
| `endpoint` | `TRAILGREP_S3_ENDPOINT` | Amazon S3 | Base URL of another store. See [S3-compatible storage](s3-compatible.md) |
| `addressing_style` | `TRAILGREP_S3_ADDRESSING_STYLE` | `auto` | `virtual` puts the bucket in the host name, `path` puts it in the path |
| `role_arn` | `TRAILGREP_S3_ROLE_ARN` | None | Role to assume before reading |
| `external_id` | `TRAILGREP_S3_EXTERNAL_ID` | None | External ID for that role |
| `profile` | `AWS_PROFILE` | `default` | Profile in the shared AWS files |

If the region is wrong, S3 names the right one in its answer. Trailgrep then repeats the
request in that region and remembers it for the bucket.

## Hear about new objects through SQS

Listing a large bucket to find new files is slow. S3 can instead send a message to an
SQS queue for each object it stores. Trailgrep reads the queue, ingests each object and
deletes the message only after every object named in it was ingested.

### Set up the notification

Create a standard SQS queue in the bucket's region, with a dead-letter queue.
[AWS setup](../../getting-started/aws-setup.md) creates both, together with the access
policy below.

The queue's access policy must let S3 send to it, and only for your bucket:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowS3ToSend",
      "Effect": "Allow",
      "Principal": {"Service": "s3.amazonaws.com"},
      "Action": "sqs:SendMessage",
      "Resource": "arn:aws:sqs:us-east-1:111122223333:trailgrep-new-objects",
      "Condition": {
        "ArnLike": {"aws:SourceArn": "arn:aws:s3:::example-logs"},
        "StringEquals": {"aws:SourceAccount": "111122223333"}
      }
    }
  ]
}
```

Save the notification configuration as `notification.json`. The filter is optional; it
limits messages to keys that start with a prefix.

```json
{
  "QueueConfigurations": [
    {
      "Id": "trailgrep-new-objects",
      "QueueArn": "arn:aws:sqs:us-east-1:111122223333:trailgrep-new-objects",
      "Events": ["s3:ObjectCreated:*"],
      "Filter": {
        "Key": {"FilterRules": [{"Name": "prefix", "Value": "AWSLogs/"}]}
      }
    }
  ]
}
```

Apply it to the bucket:

```bash
aws s3api put-bucket-notification-configuration \
  --bucket example-logs \
  --notification-configuration file://notification.json
```

> **Warning** This command replaces the bucket's whole notification configuration. If
> the bucket already notifies something else, read the current configuration with
> `aws s3api get-bucket-notification-configuration`, add the queue to it, and apply the
> merged document.

When you save the configuration, S3 sends one test message to the queue. Trailgrep
recognizes it and deletes it.

### Notification shapes that are understood

| How the message reaches the queue | Understood |
|---|---|
| S3 sends straight to the queue | Yes |
| S3 sends to an SNS topic, and the queue subscribes to the topic | Yes, with raw message delivery on or off |
| S3 sends to EventBridge, and a rule targets the queue | Yes, for `Object Created` events |

Events that do not create an object, such as deletes, are deleted from the queue without
any work. A message that is not an S3 notification at all is left on the queue, so that
your dead-letter queue collects it.

S3 encodes object keys in its notifications: a space arrives as `+`. Trailgrep decodes
them. EventBridge events are taken to carry the key unencoded.

> **Note** The EventBridge key handling is an assumption. The AWS reference for these
> events does not say how keys are encoded, and it was not checked against a live event.
> If keys with spaces or non-ASCII characters fail to load through EventBridge, use a
> direct or SNS notification instead.

### Read the queue

```python
from trailgrep.aws.sqs import S3EventSource, SqsClient
from trailgrep.objstore import open_store

queue = SqsClient("https://sqs.us-east-1.amazonaws.com/111122223333/trailgrep-new-objects")
source = S3EventSource(queue, visibility_timeout=300)
store = open_store("s3://example-logs?region=us-east-1")

for event in source.poll():
    bucket, key, size, etag = event
    try:
        with store.open(key) as body:
            data = body.read()
    except Exception:
        source.fail(event)
    else:
        source.ack(event)
source.close()
```

- `poll()` waits up to 20 seconds for messages and returns the objects they announce.
- `ack(event)` confirms one object. The message is deleted once all its objects are
  confirmed.
- `fail(event)` makes the message visible again after `retry_delay` seconds, 60 by
  default.
- While objects are being worked on, `heartbeat()` keeps their messages hidden from
  other readers. `start_heartbeat()` runs it on a background thread.
- `notifications()` yields objects without end, and `None` whenever the queue is quiet.
  That is the form the ingest runner's `watch` method reads.

Delivery is at least once. If the process stops before an object is confirmed, the
message becomes visible again and the object is read again. SQS can also deliver a
message twice by itself. Ingest must therefore tolerate seeing an object twice; Trailgrep
keeps a record per object and ETag for that purpose.

> **Note** On 24 December 2026 no server setting or command-line option starts the
> queue reader. The classes above are the building blocks, and the example shows how they
> fit together.

## Limits

- Not tested against live S3, SQS or STS.
- Uploads use one `PutObject` request, so an object can be at most 5 GB. Multipart
  upload is not built.
- Object versions, server-side encryption request headers, object tagging and S3 Select
  are not built. Buckets that encrypt by default work, because S3 decrypts on read.
- `credential_process`, IAM Identity Center (SSO) profiles and `credential_source` in
  the shared files are not supported. Version 1 of the instance metadata service is
  never used.
- Only standard SQS queues are assumed. FIFO queues were not considered.
- The queue reader does not check that a message's bucket is one you expect. Restrict
  who can send to the queue with the queue policy above.
