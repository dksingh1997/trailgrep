---
title: "Why one Amazon Bedrock request can appear twice in CloudTrail"
description: "Separate Bedrock streaming calls from completion events and retries before you flag a spike in AI agent activity or estimate request volume."
order: 470
---

# Why one Amazon Bedrock request can appear twice in CloudTrail

A team switches its document assistant to streaming replies. The next morning its CloudTrail dashboard shows twice as many model calls. Before you cut the agent's request budget, check what the chart counts.

For a streaming operation such as `ConverseStream`, Amazon Bedrock can record both the API call and the end of the stream. The two events share an operation name and a caller. Counting rows by operation alone can make a single request look like a retry.

## Separate the start from the finish

Pick a quiet interval when one test agent made a known request. Record its AWS account, region and the request ID returned by the SDK. In Trailgrep, start with the [CloudTrail files](../ingestion/sources/aws-cloudtrail.md) for that period.

```query
_type=aws:cloudtrail eventSource=bedrock.amazonaws.com eventName=ConverseStream
| stats count() as records by awsRegion, eventCategory, eventType
```

An `AwsApiCall` describes the request. An `AwsServiceEvent` can describe the completed stream. A trail that records both management and Bedrock data events can receive four rows for one stream, one call and one completion in each category. The completion carries the token counts. Only the API call went through the permission check. Overlapping trails can also deliver copies of the same record.

Open the individual events to check which completion belongs to which request.

```query
_type=aws:cloudtrail eventSource=bedrock.amazonaws.com eventName=ConverseStream
| sort _time
| table _time, eventType, requestID, serviceEventDetails.parentRequestId, eventID
```

The completion has a request ID of its own. Follow `serviceEventDetails.parentRequestId` back to the original call. Here's a small example with shortened identifiers.

| Time, UTC | Record | Request ID | Parent |
|---|---|---|---|
| 09:14:01 | API call | A | |
| 09:14:03 | API call | B | |
| 09:14:04 | Stream complete | C | B |
| 09:14:08 | Stream complete | D | A |

The second stream finished first. Matching each completion to the oldest outstanding call would give both requests the wrong duration.

## Decide whether the agent repeated work

For an invocation count, select one complete event category, keep the API calls and check for duplicate deliveries. Inspect errors separately. A request reaching the API can still fail. If a completion appears to be missing, widen the end of the interval to include longer streams.

Two distinct request IDs still leave a question. Did the agent need two answers, or did it repeat a step after a timeout? Compare both IDs with the [operation and attempt IDs](ai-agent-audit-logs.md) in the application. If two workers retried the same step, check the tool that consumes the answer for duplicate actions. You can resolve the counting problem without copying prompts into the SIEM.
