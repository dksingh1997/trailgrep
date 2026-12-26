---
title: Incident response
description: Work from one suspicious address to the full path of an intrusion across Okta and CloudTrail, record it in a case, and confirm that containment worked.
order: 10
summary: Go from one indicator to a timeline across identity and cloud logs, with the queries to run at each step.
persona: Incident responder
---

# Incident response

## Who it is for

Incident responders and on-call engineers. Often it is one person, at an inconvenient
hour, who did not write the detection and does not know the affected system.

## The problem

An incident starts with one fact: an address a vendor reported, a user who says they did
not approve that sign-in, a key found in a public repository. Everything else has to be
rebuilt from logs, and each answer supplies the next question. The logs sit in different
systems with different field names, so the same person is `actor.alternateId` in one
source and `userIdentity.arn` in the next. If each pivot takes minutes, people stop
pivoting and start guessing. This page follows one intrusion from the first indicator to
the last confirmed fact, with the query for every step.

## Before you start

The steps run on the demo data, so you can repeat every one of them. Load it on an
install that has no data yet:

```bash
trailgrep demo
```

Then run each query on the search page, or with `trailgrep query "<query>" --start -14d`.
The demo covers 14 days, and this intrusion is about ten days before the end of them.
[Demo data](../getting-started/demo-data.md) describes what the demo holds.

> **Note** The results on this page come from the demo at its default size (about 200,000
> events over 14 days), loaded on 24 December 2026 into the stand-in search engine the
> tests use, with the clock set to 14:00 UTC on 20 December 2026. They were not produced
> by a real Quickwit node. The attack has the same shape in every load. Its dates depend
> on when you load the demo, and counts of ordinary activity can differ.

### Run it yourself

With the demo loaded, these three show the intrusion before you type a query.

| Open | Where in the web app | Shows |
|---|---|---|
| Saved query `Demo: everything from the three intruder addresses` | **Library**, **Saved queries** | Events by source for the three outside addresses of the demo's stories. The rows for `203.0.113.66` are this page: 56 in CloudTrail, 21 in Okta |
| Dashboard `AWS activity`, panels **Console sign-ins** and **Identity and access changes** | **Dashboards**. Set **User** to `maya.patel@example.com` | The console sign-in of step 3 and the access key of step 5 |
| Case `Okta push fatigue led to AWS access and a database backup download` | **Alerts**, **Cases** | The 13 alerts of this intrusion with notes and tasks, as in step 8 |

Through the API the same things are `GET /v1/saved-queries?q=Demo`, `GET /v1/dashboards`
and `GET /v1/cases`. The names are the ones the demo stores. The web app was not opened
for this page.

## Steps

The starting fact: your identity provider's support desk reports that the address
`203.0.113.66` was used against one of your accounts.

### 1. Find where the address appears

Search for the address as a bare word over the last 14 days. You do not need to know
which field holds it in which source.

```query
203.0.113.66 | stats count() as events, earliest() as first_seen, latest() as last_seen by _type
```

```text
_type           events  first_seen            last_seen
aws:cloudtrail  56      2026-12-10T04:11:56Z  2026-12-10T04:33:36Z
aws:vpcflow     53      2026-12-06T16:41:00Z  2026-12-20T06:17:00Z
okta:system     21      2026-12-10T04:00:00Z  2026-12-10T04:10:56Z
```

What to read from it: Okta first, then CloudTrail twelve minutes later, both inside
half an hour. The flow-log rows span the two weeks, so they are background traffic and
not part of this burst. Note the half hour. It bounds the later queries.

### 2. See what happened in Okta

```query
_type=okta:system client.ipAddress=203.0.113.66 | stats count() by eventType, outcome.result, actor.alternateId
```

```text
eventType                            outcome.result  actor.alternateId       count
system.push.send_factor_verify_push  SUCCESS         maya.patel@example.com  10
user.authentication.auth_via_mfa     FAILURE         maya.patel@example.com  4
user.authentication.auth_via_mfa     SUCCESS         maya.patel@example.com  1
user.authentication.sso              SUCCESS         maya.patel@example.com  1
user.mfa.okta_verify.deny_push       FAILURE         maya.patel@example.com  4
user.session.start                   SUCCESS         maya.patel@example.com  1
```

Ten push requests to one person, four denied, then one approved and a session. That is
push fatigue: the password was already known, and the person was worn down. The
`user.authentication.sso` row says the session was used to open another application.

### 3. See who the address became in AWS

```query
_type=aws:cloudtrail sourceIPAddress=203.0.113.66 | stats count() as calls, earliest() as first_seen, latest() as last_seen by userIdentity.arn, userIdentity.accessKeyId
```

```text
userIdentity.arn                                                                                                   userIdentity.accessKeyId  calls  first_seen            last_seen
arn:aws:iam::123456789012:user/svc-backup                                                                          AKIAN1O3QLJY0EXAMPLE      49     2026-12-10T04:23:37Z  2026-12-10T04:33:36Z
arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_AdministratorAccess_66298f1318643bd1/maya.patel@example.com  ASIA3UAF7O6JPXD0JGEQ      7      2026-12-10T04:11:56Z  2026-12-10T04:19:37Z
```

Two identities from one address. The first seven calls use Maya Patel's administrator
session. Four minutes after the last of them, the same address returns as the service
user `svc-backup` with a long-term key. Something in the first seven calls made that
possible.

### 4. See what it did

```query
_type=aws:cloudtrail sourceIPAddress=203.0.113.66 | stats count() as calls, count(errorCode) as errors by eventSource, eventName | sort -calls
```

```text
eventSource               eventName          calls  errors
s3.amazonaws.com          GetObject          48     0
s3.amazonaws.com          ListBuckets        2      0
cloudtrail.amazonaws.com  StopLogging        1      0
iam.amazonaws.com         CreateAccessKey    1      0
iam.amazonaws.com         ListAccessKeys     1      0
iam.amazonaws.com         ListUsers          1      0
signin.amazonaws.com      ConsoleLogin       1      0
sts.amazonaws.com         GetCallerIdentity  1      0
```

What to read from it: `GetCallerIdentity`, `ListUsers` and `ListAccessKeys` are someone
finding out who they are and what exists. `CreateAccessKey` is persistence,
`StopLogging` is covering tracks, and 48 `GetObject` calls are the goal. No call was
denied.

### 5. Look for persistence

A credential that survives the password reset is the thing you must not miss.

```query
_type=aws:cloudtrail sourceIPAddress=203.0.113.66 eventName=(CreateAccessKey CreateUser CreateLoginProfile UpdateLoginProfile AttachUserPolicy PutUserPolicy CreateRole UpdateAssumeRolePolicy) not errorCode:* | table _time, eventName, responseElements.accessKey.userName, responseElements.accessKey.accessKeyId
```

```text
_time                 eventName        responseElements.accessKey.userName  responseElements.accessKey.accessKeyId
2026-12-10T04:16:47Z  CreateAccessKey  svc-backup                           AKIAN1O3QLJY0EXAMPLE
```

One new key, for `svc-backup`. Every new key, user or role is a new indicator: repeat
steps 3 and 4 for each of them.

### 6. Follow the new key

```query
_type=aws:cloudtrail userIdentity.accessKeyId=AKIAN1O3QLJY0EXAMPLE | stats count() as calls, sum(additionalEventData.bytesTransferredOut) as bytes, earliest() as first_seen, latest() as last_seen by eventName, requestParameters.bucketName, sourceIPAddress
```

```text
eventName  requestParameters.bucketName  sourceIPAddress  calls  bytes        first_seen            last_seen
GetObject  example-corp-db-backups       203.0.113.66     48     16950418135  2026-12-10T04:23:52Z  2026-12-10T04:33:36Z
```

This is the impact statement: 48 objects, about 17 GB, from the database backup bucket,
in ten minutes, all from the intruder's address. The `bytes` column exists because the
trail records S3 data events. Without data events, CloudTrail shows that a bucket was
listed and nothing about what was read.

### 7. Build the timeline

Put the indicators into one query. The normalized `ecs` fields give one table from two
log formats.

```query
(203.0.113.66 or AKIAN1O3QLJY0EXAMPLE) _type=(okta:system aws:cloudtrail) | stats count() as events, earliest() as first_seen by _type, ecs.event.action, ecs.user.name, ecs.event.outcome | sort first_seen
```

```text
_type           ecs.event.action                     ecs.user.name           ecs.event.outcome  events  first_seen
okta:system     system.push.send_factor_verify_push  maya.patel@example.com  success            10      2026-12-10T04:00:00Z
okta:system     user.mfa.okta_verify.deny_push       maya.patel@example.com  failure            4       2026-12-10T04:01:13Z
okta:system     user.authentication.auth_via_mfa     maya.patel@example.com  failure            4       2026-12-10T04:01:14Z
okta:system     user.authentication.auth_via_mfa     maya.patel@example.com  success            1       2026-12-10T04:10:07Z
okta:system     user.session.start                   maya.patel@example.com  success            1       2026-12-10T04:10:08Z
okta:system     user.authentication.sso              maya.patel@example.com  success            1       2026-12-10T04:10:56Z
aws:cloudtrail  ConsoleLogin                         maya.patel@example.com  success            1       2026-12-10T04:11:56Z
aws:cloudtrail  GetCallerIdentity                    maya.patel@example.com  success            1       2026-12-10T04:12:51Z
aws:cloudtrail  ListUsers                            maya.patel@example.com  success            1       2026-12-10T04:13:42Z
aws:cloudtrail  ListAccessKeys                       maya.patel@example.com  success            1       2026-12-10T04:14:18Z
aws:cloudtrail  ListBuckets                          maya.patel@example.com  success            1       2026-12-10T04:15:12Z
aws:cloudtrail  CreateAccessKey                      maya.patel@example.com  success            1       2026-12-10T04:16:47Z
aws:cloudtrail  StopLogging                          maya.patel@example.com  success            1       2026-12-10T04:19:37Z
aws:cloudtrail  ListBuckets                          svc-backup              success            1       2026-12-10T04:23:37Z
aws:cloudtrail  GetObject                            svc-backup              success            48      2026-12-10T04:23:52Z
```

Fifteen rows tell the whole intrusion, in order, in 34 minutes. This query starts with a
bare word, so it does not run inside the engine. Check `meta.partial` in the answer: if
it is `true`, the query stopped at its scan limit and you shorten the range.

For one indicator, the entity page does the same without a query: open the address or
the user from any result, or call `GET /v1/entities/ip/203.0.113.66/timeline`. To see
what surrounded one event, including calls that carry none of your indicators, open its
context, or call `GET /v1/query/context` with the event's `_id`.

### 8. Record it in a case

A case holds the alerts of one incident, the events you pin, notes, tasks and a timeline.
The demo has already opened one, "Okta push fatigue led to AWS access and a database
backup download", with the 13 alerts the rules raised for this intrusion. Among them:

| Rule | What it saw |
|---|---|
| `okta.mfa-push-denied-then-approved` | A push approved after denials |
| `okta.impossible-travel` | Sign-ins from the Netherlands and the United States within an hour |
| `aws.iam.access-key-created-for-another-user` | The key for `svc-backup` |
| `aws.cloudtrail.logging-stopped` | The trail `prod-data-events` stopped |
| `aws.s3.bulk-download` | The backup download |
| `correlation.identity.okta-push-fatigue-then-cloud-credential` | The approved push, then a new long-lived cloud credential for the same person |

Pin the rows of steps 5 and 6 to the case and write down what you concluded.
`GET /v1/cases/{id}/export?format=markdown` gives you the record for the post-incident
report. See [Cases](../triage/cases.md).

### 9. Contain, then confirm

Contain in the affected systems: end Maya Patel's Okta sessions and reset her
credentials, deactivate the key `AKIAN1O3QLJY0EXAMPLE`, and start the trail again. You
can do these by hand, or define a [playbook](../respond/index.md) in advance with the
actions `okta.user.clear_sessions` and `aws.iam.deactivate_access_key`; a playbook step
of that kind waits for a second person to approve it.

Then confirm with the same data. Run this after the key is deactivated:

```query
_type=aws:cloudtrail userIdentity.accessKeyId=AKIAN1O3QLJY0EXAMPLE | timechart span=1h count() as calls, count(errorCode) as errors
```

What to look for: from the hour of deactivation, `errors` equals `calls`, and then both
go to zero. A call that still succeeds after that hour means a credential you did not
find. The demo does not deactivate the key, so there this query returns the single
hour of the download and nothing after it.

## What you get

- The path of the intrusion in order, across two sources, from seven queries.
- An impact statement with numbers: which bucket, how many objects, how many bytes,
  from where.
- Every credential the intruder created, found by one query instead of by reading
  events.
- A case that holds the alerts, the pinned evidence and your notes, and exports as
  Markdown or JSON.
- A query that shows whether containment worked.

## What it costs

Take a company that ingests 50 GB a day of cloud, identity and code audit logs and
keeps them for a year.

- **Self-hosted**, the only way to run Trailgrep today: the software is free. You pay for
  one node (2 vCPU and 8 GB at this volume, by the table in
  [Sizing](../getting-started/sizing.md)) and for object storage. On the default `lean`
  index profile the index was 35.6% of the raw size on the one public CloudTrail data
  set that was measured, which makes about 6,500 GB for a year at this volume.
- **Hosted list price**, for a service that does not exist yet: 50 GB a day, with the
  index in your own bucket, is $172.08 a month and $2,064.96 a year on the Startup
  plan. That is the base fee of $20 a month plus $0.10 per GB ingested. An
  investigation costs nothing extra, however many queries it runs.

The figures come from `GET /v1/usage/quote?gb_per_day=50`, which answers for your own
numbers. The list price is a proposal; see
[Usage and cost](../operations/usage-and-cost.md).

## Limits

- **Not run on a real engine.** The results above came from the stand-in engine. The
  queries have not been timed on a Quickwit node at this size. See
  [Limits and status](../overview/limits.md).
- **Data that was not collected.** A backfill indexes objects that are still in your
  bucket. It cannot recover logs that were never written, and step 6 has no byte counts
  without S3 data events.
- **Bare-word searches have a scan limit.** A query that starts with a bare word reads
  at most 200,000 matching events by default and marks the answer `partial` past that.
  Count first, then fetch.
- **Host forensics.** Trailgrep has no endpoint agent. It knows what a host did only when
  an endpoint product's export is one of your sources.
- **Evidence handling.** A case has no chain-of-custody record. If the incident may end
  in court or with a regulator, keep the evidence in a system built for that.
- **Containment.** The playbook actions were tested against stand-ins, not against the
  real Okta or AWS services. There is no undo. Contain in the affected system when in
  doubt, and use Trailgrep to confirm.
