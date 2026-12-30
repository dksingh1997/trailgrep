---
title: "AWS Lambda timeouts and cold starts in AI agent tools"
description: "Match AWS Lambda application errors to invocation reports and check whether a tool completed its work before the agent gave up waiting."
order: 340
---

# AWS Lambda timeouts and cold starts in AI agent tools

An agent gives an order tool two seconds to respond. At two seconds the agent reports a timeout. Should it submit the order again?

Find the Lambda request ID for that attempt. If the caller timed out before receiving one, look up the caller's operation ID in the function's application logs and collect every invocation that handled it. Compare the function's report with the caller's deadline, then check the order system for a receipt. A cold start can make the caller give up while the function is still running. Even a timeout reported by Lambda leaves open the possibility that the order was saved.

## Put errors beside the right report

A single log stream can contain many invocations. In Trailgrep's [AWS Lambda logs](../ingestion/sources/aws-lambda.md), a platform report carries `record.requestId`. The structured application error in this example carries `requestId` at the top level. Use the first available ID to put the two kinds of record together.

```query
_type=aws:lambda ecs.resource.name=process-orders (type=platform.report OR level=ERROR)
| eval invocation = coalesce(record.requestId, requestId)
| eval result = coalesce(record.status, ecs.error.code, level)
| sort invocation
| table invocation, result, record.metrics.initDurationMs, record.metrics.durationMs
```

With the connector's sample events, you get three rows for two invocations. The IDs below are shortened for readability.

| Request ID starts with | Result | Init duration | Duration |
| --- | --- | --- | --- |
| `79b4f56e` | `timeout` | Unreported | 3,000 ms |
| `8f507cfc` | `ReferenceError` | | |
| `8f507cfc` | `success` | 130.49 ms | 15.74 ms |

Only the first invocation has an explicit timeout. For the other, initialization took longer than the reported execution duration. Its application logged an error saying that `order` was undefined. Open the original text report and you'll see no status field. Trailgrep's text parser supplies `success` when that field is absent. That value cannot tell you whether the order was accepted.

## How much time went into startup?

Compare the invocation with others running the same function version. Look at the caller's send and receive times alongside the initialization and execution durations. In this example, 130.49 ms of initialization alone falls well short of the two-second deadline. Check for time waiting in the gateway and for delays returning the response. If Cloudflare sits in front of the tool, [compare the edge and origin responses](cloudflare-ai-agent-requests.md) for that attempt.

A blank initialization column doesn't establish a warm start. After a failure, Lambda can initialize the environment again and include that time in the reported duration without a separate initialization figure.

## Before letting the agent retry

Have the handler log its Lambda request ID with the [agent's operation and attempt IDs](ai-agent-audit-logs.md) before calling the order service. Keep the operation ID stable across retries so the service can recognize a duplicate. Give each attempt its own ID so you can tell which invocation got the first receipt.

In a test account, have the order service save a synthetic order and delay its reply past the caller's deadline. Verify that a retry with the same operation ID returns the original receipt. Check the order count as well. Two handlers could have created separate orders before either returned a receipt. If the test produces two orders, [pause automatic retries](ai-incident-response.md) until the service can enforce that guarantee.
