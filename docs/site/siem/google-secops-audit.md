---
title: "Who created a service account key? Check Google SecOps"
description: "Distinguish the caller from the account that received a new Google Cloud key and check how Google SecOps recorded the operation."
order: 130
---

# Who created a service account key? Check Google SecOps

Find the `google.iam.admin.v1.CreateServiceAccountKey` entry in the project's Admin Activity log. Read `protoPayload.authenticationInfo.principalEmail` for the caller and `protoPayload.resourceName` for the service account that received the key. Check the operation status before recording a successful creation.

In Google Security Operations (Google SecOps, formerly Chronicle), open the original audit entry alongside the normalized event. If your search started with a service account email, check where that address appears. It could belong to the caller or to the account named in the request.

## Read one creation record

Consider the [sample Google Cloud audit entry](../ingestion/sources/gcp-audit.md). Its request names an account by email, while the resource name ends in a number. The resource labels let you connect the two.

| Field in the sample | What it establishes |
| --- | --- |
| `protoPayload.authenticationInfo.principalEmail` | The caller was `alice@example.com`. |
| `protoPayload.request.name` | The request named `deployer@example-project.iam.gserviceaccount.com`. |
| `resource.labels.unique_id` | The target account's ID, `100000000000000000101`, matches the end of `protoPayload.resourceName`. |
| `protoPayload.requestMetadata.callerIp` | The request came from `198.51.100.24`. |
| `protoPayload.status` | The empty status object in this example indicates success. |

The entry records a successful check for `iam.serviceAccountKeys.create`. A caller can pass that check and still get an error from the operation. If the status code is nonzero, read `protoPayload.status.message` before counting a new key.

Alice's identity created a key for the deployer account. Which key? The sample omits the new key's ID. One tempting field, `authenticationInfo.serviceAccountKeyName`, identifies a key used to authenticate the **caller** when present. Using it here could send you looking for the wrong credential.

Compare the deployer account's key inventory and creation times with the audit entry. If several keys fit, keep the match unresolved until you have the issued key ID.

Once you have that ID, look for its full key name on later calls by the deployer account. Some services, including Compute Engine, omit the key name. A call by the deployer with that field missing still belongs in the timeline, with the credential marked unknown.

## Check what Google SecOps indexed

Find the original entry by method name and narrow the time range around its `timestamp`. Keep the project, `logName` and `insertId` together so you can recognize the same entry in an export.

In the normalized view, check which fields hold the caller, the target and the outcome. Repeat the search using the caller field alone. If the result only turns up under the target account, inspect the parser mapping before relying on an alert grouped by user.

When the entry is missing from both views, check whether the log sink includes the project and routes Admin Activity entries.

Compare `timestamp` with `receiveTimestamp` to measure the delay before Cloud Logging received the event. Check the SecOps ingestion time separately to find delays further downstream. An existing sanitized record is enough for this check. You can leave live credentials untouched.

## Cross-check an exported copy in Trailgrep

These searches need a `gcp:audit` connection. The standard demo contains Google Workspace activity, which is a different feed. Select the same interval in Trailgrep and list each call with the original caller and target.

```query
_type=gcp:audit protoPayload.methodName=google.iam.admin.v1.CreateServiceAccountKey
| table _time, insertId, protoPayload.authenticationInfo.principalEmail, protoPayload.resourceName, ecs.event.outcome
```

To check whether other requests came from the same address, group the calls by IP.

```query
_type=gcp:audit protoPayload.methodName=google.iam.admin.v1.CreateServiceAccountKey | stats count() by protoPayload.requestMetadata.callerIp
```

Several callers can share one address. Open the individual records for that IP and compare their caller fields. If the key belongs to an automated worker, [match the service account to the run](ai-agent-identity.md) before assigning responsibility.
