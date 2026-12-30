---
title: "Did an AI agent open a Kubernetes exec session?"
description: "Use Kubernetes audit stages and response codes to distinguish a denied pod exec request from an open stream and identify the service account involved."
order: 330
---

# Did an AI agent open a Kubernetes exec session?

Look for the pod's `exec` subresource in the API server audit log. Read `user.username` for the authenticated caller, then follow the request's `auditID` through the recorded stages. A request for a shell can appear in the log even when Kubernetes refuses to open one.

Suppose an on-call engineer asks an AI assistant to explain why the payments API keeps restarting. The assistant is allowed to read logs. A minute later an alert reports a request to run `sh` in a payments pod. Before granting the assistant more access or declaring a breach, check how the API server answered.

## Find the caller and the pod

In Trailgrep's [Kubernetes audit log](../ingestion/sources/k8s-audit.md), the normalized resource type combines the resource and subresource. Searching for `pods/exec` lets you see the verbs that clients actually used. Select the affected cluster's logs and a time range covering the investigation.

```query
_type=k8s:audit ecs.resource.type="pods/exec" objectRef.namespace=payments
| sort stageTimestamp
| table stageTimestamp, auditID, user.username, verb, objectRef.name, stage, responseStatus.code
```

The sample returns one row. The caller is `system:serviceaccount:ci:build-runner`. The account belongs to the `ci` namespace. Its target, pod `api-7c9d8b6f5-x2k4q`, belongs to `payments`. The verb is `create` and the response at `ResponseComplete` is 403. Kubernetes denied this request. The word `create` describes what the client asked for.

Check for retries with other audit IDs, including requests against replacement pods. Multiple rows with the same audit ID can describe a single attempt. A pod name can also be reused. Compare the pod UID when available, or check the creation and deletion times.

## What would an open session look like?

| Evidence | Interpretation |
| --- | --- |
| Only `RequestReceived` | The API server received the request. Check whether the audit policy omits later stages. |
| An authorization decision of `allow` | The request passed authorization. The connection could still fail. |
| A WebSocket upgrade with HTTP 101 | The connection switched to streaming. You still need separate evidence of commands and their results. |

Try the same search in the last 14 days of [Trailgrep's demo](../getting-started/demo-data.md). The `deployer` service account in the `ci` namespace receives a 101 for `debug-shell`. The [network investigation](network-siem-investigation.md) picks up the case with a process and socket on that node.

An initial command can appear in the request URI. Later input typed into an interactive shell travels over the stream. Consult restricted session recordings or runtime process events if you need to establish what ran. Treat the URI itself as sensitive because arguments can contain credentials.

## Can the assistant still do its job?

Check for `impersonatedUser` on the original event and trace the [service account back to a workload](ai-agent-identity.md). If several jobs share the runner, match the tool request to the job record before attributing it to the assistant.

From a controlled test workload using the assistant's identity, run `kubectl auth can-i get pods --subresource=log -n payments`. Expect yes. Repeat for the `exec` subresource with both `get` and `create`. Expect no for each. These checks evaluate current permissions without opening a shell. If either allows exec, review the role bindings that grant it, including grants to the account's groups.
