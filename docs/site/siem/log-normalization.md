---
title: "Log normalization that keeps the caller and target straight"
description: "Follow an AWS key creation through a SIEM mapping and test whether normalized fields still identify the right caller, account and credential."
order: 920
---

# Log normalization that keeps the caller and target straight

An administrator creates a key for a backup account. The audit event contains two user names and two key IDs. A parser can extract all four perfectly and still leave an analyst searching for the wrong key.

Log normalization gives fields from different systems a consistent meaning and representation. Parsing breaks the record into fields. Normalization decides which person, resource, action and outcome each field describes. The test is whether a search using those fields answers the same question as the original record.

## Read a key creation side by side

In the last 14 days of [Trailgrep demo data](../getting-started/demo-data.md), run this search. The [CloudTrail source](../ingestion/sources/aws-cloudtrail.md) keeps the vendor fields and adds a normalized object called `ecs`.

```query
_type=aws:cloudtrail eventName=CreateAccessKey requestParameters.userName=svc-backup
| table userIdentity.arn, ecs.user.name, ecs.user.target.name, ecs.user.access_key.id, responseElements.accessKey.accessKeyId
```

The demo shows a role session named for Maya Patel. The session uses one credential to create another for `svc-backup`.

| Question | Original field | How to read the result |
| --- | --- | --- |
| Who asked? | `userIdentity.arn` | Keep the full role session ARN alongside the shorter `ecs.user.name` |
| Who received a key? | `requestParameters.userName` | This is `ecs.user.target.name` in the example |
| Which key signed the request? | `userIdentity.accessKeyId` | This becomes `ecs.user.access_key.id` |
| Which key did the request create? | `responseElements.accessKey.accessKeyId` | Keep this response field for the next search |

To find out what the new key did, copy its ID from the **response**. Search for that value in `userIdentity.accessKeyId` on subsequent events. In the demo it leads to [reads of database backups](security-incident-response.md). Following the signing key from the first row would trace the administrator's activity instead.

## Try a record where the convenient assumption breaks

Keep a few small input records and their expected results with every mapping. Change the sample above into a denied request. Leave the caller and requested user in place, add an access error and remove the response. The target is still known. The outcome should now be failure and there should be no new key ID.

Next, remove the target name. Check that your mapping leaves it absent unless another field establishes the target. Substituting the caller to avoid a blank column would hide how often the source omits that detail.

For a second source, inspect an [Okta event](../ingestion/sources/okta-system.md) with both a user and an application in its target list. Reverse their order. Selecting the first item regardless of type can quietly turn an application name into a person. Keep the original list when a normalized field can represent only one target.

## Decide when to apply a mapping

An ingest mapping gives every reader the same stored fields. Changing it can leave old and new events with different meanings. A search-time mapping can reinterpret history immediately, so rerunning last month's saved report may now give different results.

Record the mapping version with the test cases. Before switching, compare the old and new searches by source event ID and inspect the records that moved between groups. Check missing values separately. A stable total can conceal a complete swap of caller and target. If you're choosing a shared schema, [compare OCSF and ECS](ocsf-vs-ecs.md) against those same cases.
