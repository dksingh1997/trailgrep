---
title: "Which logs can a SIEM and an observability platform share?"
description: "Work out which security and application logs can share a pipeline, where to split them and how sampling affects an investigation."
order: 70
---

# Which logs can a SIEM and an observability platform share?

Security and observability teams can share log collection when the pipeline preserves the events each team needs. Route audit records to a restricted destination before sampling traces or rolling requests up into metrics. Give service owners a way to find the relevant audit event without giving every dashboard reader access to it.

## A backup job runs at the wrong time

At lunchtime, reads from the payments backup bucket spike. Restores usually run overnight. An engineer can use a graph of bytes per minute to see when the burst began and compare it with service latency. The responder looking into the unexpected timing needs to know which credential read the objects and who issued it.

Try that investigation on the last 14 days of [Trailgrep's demo data](../getting-started/demo-data.md). This chart uses S3 data events recorded by CloudTrail. When [choosing log sources](siem-log-sources.md) for your own account, verify that object reads are enabled for the bucket in question.

```query
_type=aws:cloudtrail eventName=GetObject requestParameters.bucketName=example-corp-db-backups
| timechart span=1m sum(additionalEventData.bytesTransferredOut) as bytes
```

Zoom in on the burst and open one of the underlying events. The caller is `svc-backup`. That sounds like the right account for the job. The important field is `userIdentity.accessKeyId`.

Widen the time range again and look for a new key issued to that service account.

```query
_type=aws:cloudtrail eventName=CreateAccessKey requestParameters.userName=svc-backup
| table _time, userIdentity.arn, responseElements.accessKey.accessKeyId, eventID
```

Compare the [new key ID in the response](log-normalization.md) with the one on the read. In the demo they match. The `userIdentity.arn` on the creation event identifies the principal that requested the key. The same field on the object read identifies the service user. Send the creation event to whoever can [check the approval for that change](privileged-access-audit.md).

## Decide where the logs split

Remove the key ID and the bytes chart looks exactly the same. The responder can still name `svc-backup` but has no way to tell which of its keys signed the request. Split the audit stream before that field gets dropped.

| What to keep | Who needs it | What to test |
| --- | --- | --- |
| Request counts, bytes and latency by service | Service owners | Does the graph still show the start and end of the burst? |
| Individual reads with bucket, object, caller, key ID and time | Incident responders | Can you find every read made with that key, including reads outside the spike? |
| Key creation and deletion events with actor and target | Security and audit teams | Can you recover the event that issued the key after the operational logs expire? |

Keep secrets and authorization headers out of both paths. A key identifier is enough for this comparison. Avoid putting it in a metric label, where each new value creates another time series and exposes the identifier to dashboard readers.

In Trailgrep, [data scopes](../admin/data-scope.md) control which indexes, events and fields a role can read. Test the queries as each role. A masked field is unavailable to that reader's queries, so a panel that depends on it can fail even when the underlying data is intact.

## Is a second full copy worth keeping?

At 10 GB per day, keeping two complete copies for 30 days means 600 GB of logical input. Keeping one for 30 days and one for seven brings that to 370 GB. Measure [compressed files and searchable copies](siem-storage-retention.md) separately before estimating the bill.

Try the investigation again for a read that's eight days old. Test the link from the dashboard with a service owner's account, then have a responder follow it using their own permissions. If the only record of the key ID expired yesterday, keep that field in the longer-lived audit copy before shortening retention. If the event is there but the search is too slow or incomplete, test the query on the proposed [index profile](../ingestion/index-profiles.md) before committing to it.
