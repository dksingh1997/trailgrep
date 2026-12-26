---
title: Amazon SNS sink
description: Publish each alert to an Amazon SNS topic so that queues, functions and subscribers in your AWS account receive it.
order: 120
---

# Amazon SNS sink

The Amazon SNS sink publishes each alert to a topic. Use it to fan alerts out inside AWS:
to an SQS queue, a Lambda function, an email subscription or another account. The sink
signs its requests itself with AWS Signature Version 4 and needs no AWS SDK.

> **Note** Status: tested here only against the documented SNS Publish request format and the Signature Version 4 test vectors that AWS publishes, not against the live service. The setup steps in AWS were not run for this page.

## Set up

1. Create an SNS topic, or pick one, and note its ARN.
1. Create an IAM user or role for Trailgrep with a policy that allows only `sns:Publish` on
   that topic.
1. Create an access key for it and copy the key ID and the secret into the sink.

A policy for the principal looks like this. It was not applied to an account for this
page.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "sns:Publish",
      "Resource": "arn:aws:sns:us-east-1:111122223333:trailgrep-alerts"
    }
  ]
}
```

## Configure the sink

```yaml
name: aws-alert-topic
type: sns
config:
  topic_arn: arn:aws:sns:us-east-1:111122223333:trailgrep-alerts
  access_key_id: AKIDEXAMPLE
  secret_access_key: wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY
```

The key pair above is the example pair from the AWS documentation. It is not a real
credential.

See [Sinks](../sinks.md) for how to create a sink and for the options every sink shares.

## Fields

| Field | Type | Required | Secret | Description |
|---|---|---|---|---|
| `topic_arn` | string | yes | no | ARN of the topic, for example arn:aws:sns:us-east-1:111122223333:alerts. |
| `access_key_id` | string | yes | no | Access key ID. |
| `secret_access_key` | secret | yes | yes | Secret access key of a principal allowed to call sns:Publish. |
| `session_token` | secret | no | yes | Session token, when the keys are temporary. |
| `message_format` | enum | no | no | json sends the detection record; text sends a readable summary. Default: `json`. One of: `json`, `text`. |
| `endpoint_url` | url | no | no | SNS endpoint. Default: the regional endpoint taken from the topic ARN. |

The region and the endpoint come from the topic ARN. A topic in `us-east-1` is published
to `https://sns.us-east-1.amazonaws.com/`.

## What is sent

This is the request for the sample alert on the
[alert formatting](../alert-formatting.md) page. The body is form-encoded on the wire; it
is shown here one parameter to a line with the `Message` value unfolded. The
`Authorization` header carries the signature and is hidden.

```text
POST https://sns.us-east-1.amazonaws.com/
Content-Type: application/x-www-form-urlencoded; charset=utf-8
User-Agent: trailgrep-sinks/1
X-Amz-Date: 20261220T100500Z
Authorization: [redacted]

Action=Publish
Version=2010-03-31
TopicArn=arn:aws:sns:us-east-1:111122223333:trailgrep-alerts
Subject=Access key created for deploy-bot by arn:aws:iam::111122223333:user/alice
Message={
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
MessageAttributes.entry.1.Name=event
MessageAttributes.entry.1.Value.DataType=String
MessageAttributes.entry.1.Value.StringValue=alert.triggered
MessageAttributes.entry.2.Name=severity
MessageAttributes.entry.2.Value.DataType=String
MessageAttributes.entry.2.Value.StringValue=high
MessageAttributes.entry.3.Name=rule_id
MessageAttributes.entry.3.Value.DataType=String
MessageAttributes.entry.3.Value.StringValue=aws.iam.access-key-created-for-another-user
```

- `Message` is the detection record as JSON with a `trailgrep` object added. The
  [webhook sink](webhook.md) page describes that object.
- `Subject` is the alert title, cut at 100 characters and reduced to ASCII, which is what
  SNS accepts for a subject.
- The message attributes `event`, `severity` and `rule_id` let a subscription filter
  messages without parsing the body.
- When the alert is closed in Trailgrep, the sink publishes the record again with the
  attribute `event` set to `alert.resolved`.

## Readable text instead of JSON

Set `message_format: text` when people read the messages, for example through an email
subscription.

```yaml
name: aws-alert-email
type: sns
config:
  topic_arn: arn:aws:sns:us-east-1:111122223333:trailgrep-alerts
  access_key_id: AKIDEXAMPLE
  secret_access_key: wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY
  message_format: text
```

```text
POST https://sns.us-east-1.amazonaws.com/
Content-Type: application/x-www-form-urlencoded; charset=utf-8
User-Agent: trailgrep-sinks/1
X-Amz-Date: 20261220T100500Z
Authorization: [redacted]

Action=Publish
Version=2010-03-31
TopicArn=arn:aws:sns:us-east-1:111122223333:trailgrep-alerts
Subject=Access key created for deploy-bot by arn:aws:iam::111122223333:user/alice
Message=Access key created for deploy-bot by arn:aws:iam::111122223333:user/alice

A principal created an access key for a different IAM user, a common persistence step.

1 matching event in 5m for userIdentity.arn = arn:aws:iam::111122223333:user/alice.

Source IP: 198.51.100.7
Alert: https://trailgrep.example.com/alerts/d_01JFM3Z8Q4X7T2V9B6KDNRHW5C
Runbook: https://example.com/runbooks/iam-keys
MessageAttributes.entry.1.Name=event
MessageAttributes.entry.1.Value.DataType=String
MessageAttributes.entry.1.Value.StringValue=alert.triggered
MessageAttributes.entry.2.Name=severity
MessageAttributes.entry.2.Value.DataType=String
MessageAttributes.entry.2.Value.StringValue=high
MessageAttributes.entry.3.Name=rule_id
MessageAttributes.entry.3.Value.DataType=String
MessageAttributes.entry.3.Value.StringValue=aws.iam.access-key-created-for-another-user
```

## Filter by attribute

A subscription filter policy such as the following delivers only high and critical
alerts to one subscriber. It was not applied to an account for this page.

```json
{
  "severity": ["high", "critical"],
  "event": ["alert.triggered"]
}
```

## FIFO topics

For a topic whose name ends in `.fifo` the sink adds `MessageGroupId`, set to the rule ID,
and `MessageDeduplicationId`, a hash of the detection ID and the action. SNS then drops a
repeated delivery of the same alert inside its five-minute deduplication window.

## Signing

Each attempt is signed at send time with the `X-Amz-Date` shown above, so a retry has a
fresh signature. Temporary credentials work when you also set `session_token`; the sink
then sends `X-Amz-Security-Token`. The sink does not refresh temporary credentials. When
they expire, deliveries fail until you update the sink.

## Responses and retries

- SNS answers `200` with a message ID.
- `5xx` responses are retried. SNS reports throttling with a `400` and an error code such
  as `Throttling`; the sink reads the code and retries those too.
- Other `400` and `403` responses fail at once. `InvalidClientTokenId` and
  `SignatureDoesNotMatch` mean the key pair is wrong. `AuthorizationError` means the
  policy does not allow `sns:Publish` on the topic.

## Limits

- Credentials are a key pair in the sink. The sink does not read an instance profile, a
  container role or a shared credentials file.
- SNS accepts 256 KB per message. A larger alert is published without its sample events
  and with `"truncated": true`.
- Server-side encryption and delivery to subscribers are settings of the topic, not of
  this sink.
