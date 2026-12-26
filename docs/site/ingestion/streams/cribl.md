---
title: Cribl
description: Send events from Cribl Stream or Cribl Edge to Trailgrep, either to the HTTP push endpoint or as files in an S3 bucket that Trailgrep reads.
order: 60
---

# Cribl

Cribl Stream and Cribl Edge route events from many sources to many destinations. Trailgrep
does not connect to Cribl. Instead, you add a destination in Cribl that delivers to
Trailgrep. There are two ways: post events to Trailgrep's HTTP push endpoint, or write files
to an S3 bucket that Trailgrep reads.

> **Note** Status on 24 December 2026. Trailgrep's S3 connection is built to the
> documented protocol and tested against recorded or constructed bytes, not against the
> live service. Nothing on this page was tried with a Cribl deployment. The HTTP
> receivers are another part of Trailgrep; this page describes them as the API
> specification defines them. Names of Cribl settings follow Cribl's documentation and
> may differ in your version.

## Choose a way

| Question | HTTP push | S3 |
|---|---|---|
| Delay | Seconds | The time Cribl keeps a file open, plus the time to notice and read it |
| Trailgrep must be reachable from Cribl | Yes | No. Both sides only need the bucket |
| If Trailgrep is down | Cribl queues or drops, depending on its backpressure setting | Files wait in the bucket |
| Replay | From Cribl only | Read the files again |
| Good for | Low volume, quick feedback | High volume, and anything you want to keep as files |

If you are unsure, use S3. The files are a durable copy, and Trailgrep does not have to be
running when Cribl delivers.

## Send to the HTTP push endpoint

Trailgrep's API defines two receivers.

| Receiver | Path | Sign-in | Body |
|---|---|---|---|
| Generic HTTP | `POST /v1/collect/http/{receiver_id}` | The receiver's own token | One JSON object, a JSON array, or newline-delimited JSON |
| Splunk HEC compatible | `POST /services/collector/event` and `POST /services/collector/raw` | `Authorization: Splunk <token>` | The Splunk HTTP Event Collector format |

Create the receiver in Trailgrep first. Trailgrep generates the URL and the token for it.

Then, in Cribl, use one of these destinations:

- **Webhook.** Set the URL to the generic receiver. Use the POST method and
  newline-delimited JSON as the format. Add the receiver's token as Trailgrep shows it.
- **Splunk HEC.** Set the endpoint to your Trailgrep address followed by
  `/services/collector/event`, and set the HEC token to the receiver's token. Use this
  when a pipeline already shapes events for Splunk.

Keep batches moderate, a few megabytes at most, so that one failed request does not
resend much. Turn on Cribl's persistent queue for the destination if events must
survive a Trailgrep outage.

> **Note** On 24 December 2026 this page could not confirm whether the receivers accept
> compressed request bodies. Leave compression off in the Cribl destination until you
> have tried it.

## Send to S3

1. In Cribl, add an Amazon S3 destination that writes to a bucket and prefix of your
   choice, for example `s3://example-logs/cribl/`.
2. Set the data format to JSON, so that each line of a file is one event.
3. Set compression to gzip.
4. Choose how long a file may stay open. A shorter time means fresher data in Trailgrep and
   more, smaller files.
5. Give Cribl permission to write to the prefix, and Trailgrep permission to list and read
   it. See the [IAM policy](../storage/amazon-s3.md#iam-policy).
6. Have the bucket announce new objects to an SQS queue. See
   [Hear about new objects through SQS](../storage/amazon-s3.md#hear-about-new-objects-through-sqs).
7. In Trailgrep, add an index rule for the prefix with the format `jsonl` and the
   compression `gzip`.

The same steps work with an S3-compatible store, Google Cloud Storage or Azure Blob
Storage as the destination, except step 6: for those, Trailgrep finds new files by listing.
See [Cloud storage](../storage/index.md).

## Other routes through Cribl

Cribl can also write to Kafka and to Amazon Kinesis. Trailgrep can read both directly, with
the limits on the [Kafka](kafka.md) and [Amazon Kinesis](amazon-kinesis.md) pages. If
you use the Kafka destination, set its compression to gzip or none. Trailgrep cannot read
Snappy, LZ4 or Zstandard batches.

## Limits

- Not tested with Cribl Stream, Cribl Edge or Cribl Cloud.
- The HTTP receivers are described from the API specification. This page does not
  claim that they were exercised.
- Trailgrep does not pull from Cribl and has no Cribl-specific protocol. Cribl's own TCP
  and Cribl HTTP outputs, which are meant for other Cribl nodes, are not understood.
- With S3 delivery, an event becomes searchable only after Cribl closes its file and
  Trailgrep reads it.
